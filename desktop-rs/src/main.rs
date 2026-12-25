#![cfg_attr(windows, windows_subsystem = "windows")]

extern crate gpui_kit as gpui;

mod backup;
mod desync_gen;
mod device_enroll;
mod http;
mod icons;
mod ipc;
mod network_monitor;
mod network_utils;
mod ntp_fallback;
mod privacy;
mod qr;
mod recovery;
mod state;
mod theme;
mod tray;
mod ui;
mod ui_extras;
mod vpn;
#[cfg(target_os = "macos")]
mod vps;

use std::fs;
#[cfg(target_os = "windows")]
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use gpui::{
    App, AppContext, Bounds, TitlebarOptions, WindowBounds, WindowDecorations, WindowOptions,
    point, px, size,
};

use crate::icons::TachyonAssetSource;
use crate::ui::TachyonApp;
use crate::vpn::{
    VpnManager, app_data_dir, cleanup_stale_state_on_startup, detect_passive_tun_error,
    emergency_cleanup_on_panic, flush_os_dns,
};

static IS_MAIN_GUI: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
fn raise_nofile_limit() {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return;
    }
    let max_allowed = if rl.rlim_max == libc::RLIM_INFINITY {
        65536
    } else {
        rl.rlim_max
    };
    for target in [65536u64, 32768, 16384, 10240, 4096] {
        let clamped = (target as libc::rlim_t).min(max_allowed);
        if clamped <= rl.rlim_cur {
            break;
        }
        let next = libc::rlimit {
            rlim_cur: clamped,
            rlim_max: rl.rlim_max,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } == 0 {
            break;
        }
    }
}

fn is_parent_alive(pid: u32) -> bool {
    if pid == 0 {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return GetLastError() == ERROR_ACCESS_DENIED;
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code) != 0;
            let _ = CloseHandle(h);
            !ok || code == STILL_ACTIVE
        }
    }
    #[cfg(unix)]
    {
        unsafe {
            if libc::kill(pid as libc::pid_t, 0) == 0 {
                return true;
            }
            matches!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            )
        }
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = pid;
        true
    }
}

fn parse_parent_pid(args: &[String]) -> Option<u32> {
    for w in args.windows(2) {
        if w[0] == "--parent-pid"
            && let Ok(pid) = w[1].trim().parse::<u32>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

fn run_core_worker_mode(cfg_path: &str, parent_pid: Option<u32>) -> i32 {
    let data_dir = std::path::Path::new(cfg_path)
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(app_data_dir);
    let pid_file = data_dir.join("core.pid");
    let err_file = data_dir.join("core.err");
    let ready_file = data_dir.join("core.ready");
    let stop_file = data_dir.join("config.stop");
    let _ = fs::remove_file(&err_file);
    let _ = fs::remove_file(&ready_file);
    let _ = fs::write(&pid_file, std::process::id().to_string());

    let fail = |msg: String| -> i32 {
        eprintln!("run-core: {msg}");
        let _ = fs::write(&err_file, &msg);
        let _ = fs::remove_file(&pid_file);
        1
    };

    let Ok(raw) = fs::read_to_string(cfg_path) else {
        return fail(format!("failed to read {cfg_path}"));
    };
    let Ok(root) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return fail(format!("invalid JSON in {cfg_path}"));
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let stop_file_wait = stop_file.clone();
    let ready_file_async = ready_file.clone();
    let data_dir_fix = data_dir.clone();
    let code = rt.block_on(async move {
        let mut bx = match core_runtime::start(&root).await {
            Ok(b) => b,
            Err(e) => {
                let msg = format!("{e:#}");
                eprintln!("run-core: {msg}");
                let _ = fs::write(&err_file, &msg);
                #[cfg(unix)]
                crate::vpn::fix_data_dir_files_ownership(&data_dir_fix);
                return 1;
            }
        };

        #[cfg(unix)]
        crate::vpn::fix_data_dir_files_ownership(&data_dir_fix);
        #[cfg(not(unix))]
        let _ = &data_dir_fix;

        if let Some(msg) = detect_passive_tun_error(&root) {
            eprintln!("run-core: {msg}");
            let _ = fs::write(&err_file, &msg);
            bx.shutdown_wait().await;
            #[cfg(unix)]
            crate::vpn::fix_data_dir_files_ownership(&data_dir_fix);
            return 1;
        }
        let _ = fs::write(&ready_file_async, "ok");

        let stop_loop = async {
            let mut ticks = 0u32;
            loop {
                if stop_file_wait.exists() {
                    break;
                }
                if ticks.is_multiple_of(10)
                    && let Some(ppid) = parent_pid
                    && !is_parent_alive(ppid)
                {
                    break;
                }
                ticks = ticks.wrapping_add(1);
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };

        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
                _ = stop_loop => {}
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = stop_loop => {}
            }
        }

        bx.shutdown_wait().await;
        #[cfg(unix)]
        crate::vpn::fix_data_dir_files_ownership(&data_dir_fix);
        flush_os_dns();
        0
    });

    let _ = fs::remove_file(&stop_file);
    let _ = fs::remove_file(&ready_file);
    let _ = fs::remove_file(&pid_file);
    code
}

fn find_incoming_uri_arg(args: &[String]) -> Option<String> {
    const PREFIXES: &[&str] = &[
        "tachyon://",
        "vless://",
        "vmess://",
        "trojan://",
        "ss://",
        "hysteria2://",
        "hy2://",
        "tuic://",
        "wg://",
        "awg://",
        "happ://",
        "socks://",
        "socks5://",
        "sub://",
        "ssconf://",
        "v2raytun://",
        "incy://",
        "hiddify://",
        "clash://",
        "clashmeta://",
        "sing-box://",
        "tewfai://",
        "anytls://",
        "masque://",
        "naive+https://",
        "openconnect://",
        "mieru://",
        "trusttunnel://",
    ];
    for arg in args.iter().skip(1) {
        let trimmed = arg.trim();
        let low = trimmed.to_ascii_lowercase();
        if PREFIXES.iter().any(|p| low.starts_with(p)) || low.ends_with(".tachyon-bundle") {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn write_pending_uri(uri: &str) {
    let dir = app_data_dir();
    let _ = fs::create_dir_all(&dir);
    let _ = fs::write(dir.join("pending_uri.txt"), uri);
}

pub fn take_pending_uri() -> Option<String> {
    let path = app_data_dir().join("pending_uri.txt");
    let raw = fs::read_to_string(&path).ok()?;
    let _ = fs::remove_file(&path);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn is_autostart_launch(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| a == "--autostart")
}

#[cfg(test)]
fn extract_windows_run_exe_path(reg_query_stdout: &str) -> Option<String> {
    for line in reg_query_stdout.lines() {
        let after_type = if let Some((_, rest)) = line.split_once("REG_SZ") {
            rest
        } else if let Some((_, rest)) = line.split_once("REG_EXPAND_SZ") {
            rest
        } else {
            continue;
        };
        let trimmed = after_type.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(quoted) = trimmed.strip_prefix('"') {
            if let Some(end) = quoted.find('"') {
                let path = quoted[..end].trim();
                if !path.is_empty() {
                    return Some(path.to_string());
                }
            }
        } else if let Some(tok) = trimmed.split_whitespace().next()
            && !tok.is_empty()
        {
            return Some(tok.to_string());
        }
    }
    None
}

#[cfg(test)]
fn is_windows_startup_approved(reg_query_stdout: &str) -> bool {
    for line in reg_query_stdout.lines() {
        let Some((_, rest)) = line.split_once("REG_BINARY") else {
            continue;
        };
        let hex = rest.trim();
        if hex.len() >= 2
            && let Ok(first_byte) = u8::from_str_radix(&hex[..2], 16)
        {
            return (first_byte & 1) == 0;
        }
    }
    true
}

fn should_start_minimized(pref_enabled: bool, args: &[String], has_incoming_uri: bool) -> bool {
    let cli_minimized = args
        .iter()
        .skip(1)
        .any(|a| a == "--minimized" || a == "--start-minimized");
    if cli_minimized {
        return true;
    }
    if has_incoming_uri {
        return false;
    }
    pref_enabled
}

fn build_main_window_options(cx: &App, start_minimized: bool) -> WindowOptions {
    let bounds = Bounds::centered(None, size(px(1120.0), px(760.0)), cx);
    let show = !(cfg!(target_os = "windows") && start_minimized);
    let focus = !start_minimized;
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        titlebar: Some(TitlebarOptions {
            title: Some("Tachyon".into()),
            appears_transparent: true,
            traffic_light_position: Some(point(px(12.0), px(12.0))),
        }),
        window_decorations: Some(WindowDecorations::Client),
        app_owns_titlebar_drag: true,
        window_min_size: Some(size(px(460.0), px(500.0))),
        app_id: Some("io.tachyon.desktop".to_string()),
        show,
        focus,
        ..Default::default()
    }
}

fn main() {
    #[cfg(unix)]
    raise_nofile_limit();

    std::panic::set_hook(Box::new(|info| {
        let msg = format!("PANIC: {info}\n");
        let _ = fs::write(app_data_dir().join("startup.log"), msg);
        if IS_MAIN_GUI.load(Ordering::Relaxed) {
            emergency_cleanup_on_panic();
        }
    }));

    let args: Vec<String> = std::env::args().collect();
    #[cfg(target_os = "windows")]
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let _ = std::env::set_current_dir(dir);
    }
    if args.len() >= 3 && args[1] == "--run-core" {
        let ppid = parse_parent_pid(&args[3..]);
        std::process::exit(run_core_worker_mode(&args[2], ppid));
    }
    #[cfg(target_os = "macos")]
    if args.len() >= 2 && args[1] == "--macos-helper" {
        std::process::exit(crate::vpn::run_macos_helper_daemon());
    }
    #[cfg(target_os = "linux")]
    if args.len() >= 2 && args[1] == "--linux-helper" {
        std::process::exit(crate::vpn::run_linux_helper_daemon(&args[2..]));
    }
    #[cfg(target_os = "windows")]
    if args.len() >= 2 && args[1] == "--windows-service" {
        std::process::exit(crate::vpn::run_windows_service_daemon());
    }
    #[cfg(target_os = "windows")]
    if args.len() >= 2 && args[1] == "--windows-helper" {
        std::process::exit(crate::vpn::run_windows_helper_daemon(&args[2..]));
    }
    #[cfg(target_os = "windows")]
    if args.len() >= 2 && args[1] == "--install-windows-service" {
        std::process::exit(crate::vpn::run_install_windows_service_cli());
    }
    #[cfg(target_os = "windows")]
    if args.len() >= 2 && args[1] == "--uninstall-windows-service" {
        std::process::exit(crate::vpn::run_uninstall_windows_service_cli());
    }
    if args.len() >= 2 && (args[1] == "--version" || args[1] == "version" || args[1] == "-v") {
        println!(
            "tachyon-core {}",
            option_env!("TACHYON_CORE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
        );
        return;
    }
    if let Some(code) = try_handle_cli_command(&args) {
        std::process::exit(code);
    }

    let autostart_launch = is_autostart_launch(&args);
    #[cfg(target_os = "windows")]
    if autostart_launch {
        log_autostart_event(&format!(
            "launch args={args:?} cwd={:?}",
            std::env::current_dir().ok()
        ));
    }
    if autostart_launch {
        let delay = crate::state::PersistedState::load()
            .vpn_prefs
            .autostart_delay_secs
            .min(300);
        if delay > 0 {
            std::thread::sleep(std::time::Duration::from_secs(delay as u64));
        }
    }

    let incoming_uri = find_incoming_uri_arg(&args);
    let has_incoming_uri = incoming_uri.is_some();
    if let Some(uri) = incoming_uri {
        write_pending_uri(&uri);
    }

    if !crate::tray::acquire_single_instance(!autostart_launch) {
        #[cfg(target_os = "windows")]
        if autostart_launch {
            log_autostart_event("exited: another instance already holds mutex");
        }
        return;
    }

    IS_MAIN_GUI.store(true, Ordering::Relaxed);

    if let Ok(exe) = std::env::current_exe() {
        let exe_str = exe.to_string_lossy();
        let _ = fs::remove_file(format!("{exe_str}.old"));
        let _ = fs::remove_file(format!("{exe_str}.new"));
        let _ = fs::remove_file(exe.with_extension("exe.old"));
        let _ = fs::remove_file(exe.with_extension("new"));
    }

    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to build Tokio runtime"),
    );
    let _rt_guard = rt.enter();

    cleanup_stale_state_on_startup();

    let event_queue: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    crate::tray::init(event_queue.clone());
    let initial_state = crate::state::PersistedState::load();
    #[cfg(target_os = "windows")]
    repair_windows_autostart_if_needed(initial_state.vpn_prefs.autostart || is_autostart_enabled());
    let start_minimized = should_start_minimized(
        initial_state.vpn_prefs.start_minimized,
        &args,
        has_incoming_uri,
    );
    crate::tray::set_global_hotkey(initial_state.vpn_prefs.global_hotkey_enabled);
    crate::tray::set_autostart_state(is_autostart_enabled());
    crate::tray::update_visual_status(
        crate::tray::TrayVisualState::Disconnected,
        initial_state.language.eq_ignore_ascii_case("en"),
    );
    crate::tray::set_started_hidden(start_minimized);
    let eq_cb = event_queue.clone();
    let vpn = Arc::new(VpnManager::new(Arc::new(move |msg: String| {
        if let Ok(mut guard) = eq_cb.lock() {
            guard.push(msg);
        }
    })));
    vpn.start_recovery_daemon(rt.handle());
    {
        let vpn_ipc = vpn.clone();
        rt.spawn(async move {
            let _ = crate::ipc::start_control_server(app_data_dir(), move |action, _payload| {
                let vpn_req = vpn_ipc.clone();
                async move { handle_control_ipc_action(&vpn_req, &action).await }
            })
            .await;
        });
    }

    let vpn_exit = vpn.clone();
    let rt_exit = rt.clone();

    let app_builder = gpui_kit::application().with_assets(TachyonAssetSource);
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let app_builder = app_builder.with_quit_mode(gpui::QuitMode::Explicit);

    #[cfg(target_os = "linux")]
    let linux_auto_connect_payload = if start_minimized
        && initial_state.vpn_prefs.auto_connect
        && initial_state.active_server().is_some()
    {
        Some(initial_state.build_connect_payload(None))
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let linux_update_channel = initial_state.vpn_prefs.update_channel.clone();

    app_builder.run(move |cx: &mut App| {
        gpui_kit::init(cx);

        #[cfg(not(target_os = "linux"))]
        {
            let opts = build_main_window_options(cx, start_minimized);
            let vpn_win = vpn.clone();
            let rt_win = rt.clone();
            let eq_win = event_queue.clone();
            let win_res = gpui_kit::open_window(opts, cx, move |window, cx| {
                cx.new(|cx| TachyonApp::new(vpn_win, rt_win, eq_win, true, window, cx))
            });
            #[cfg(target_os = "macos")]
            if start_minimized && let Ok(ref handle) = win_res {
                let _ = handle.0.update(cx, |_, window, _| window.minimize_window());
            }
            #[cfg(target_os = "windows")]
            match &win_res {
                Ok(_) => {
                    if autostart_launch {
                        log_autostart_event(&format!(
                            "open_window ok start_minimized={start_minimized}"
                        ));
                    }
                }
                Err(err) => {
                    log_autostart_event(&format!("open_window failed (will retry): {err:#}"));
                    let vpn_retry = vpn.clone();
                    let rt_retry = rt.clone();
                    let eq_retry = event_queue.clone();
                    cx.spawn(async move |cx: &mut gpui::AsyncApp| {
                        for delay_s in [1u64, 2, 4, 8, 15, 30] {
                            cx.background_executor()
                                .timer(std::time::Duration::from_secs(delay_s))
                                .await;
                            let done = cx.update(|cx| {
                                if !cx.windows().is_empty() {
                                    return true;
                                }
                                let opts = build_main_window_options(cx, start_minimized);
                                let v = vpn_retry.clone();
                                let r = rt_retry.clone();
                                let e = eq_retry.clone();
                                match gpui_kit::open_window(opts, cx, move |window, cx| {
                                    cx.new(|cx| TachyonApp::new(v, r, e, true, window, cx))
                                }) {
                                    Ok(_) => {
                                        log_autostart_event("open_window retry succeeded");
                                        if !start_minimized {
                                            cx.activate(true);
                                        }
                                        true
                                    }
                                    Err(err) => {
                                        log_autostart_event(&format!(
                                            "open_window retry failed after {delay_s}s: {err:#}"
                                        ));
                                        false
                                    }
                                }
                            });
                            if done {
                                break;
                            }
                        }
                    })
                    .detach();
                }
            }
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let _ = win_res;

            if !start_minimized && win_res.is_ok() {
                cx.activate(true);
            }
        }

        #[cfg(target_os = "linux")]
        {
            if start_minimized {
                if let Some(payload) = linux_auto_connect_payload {
                    let v_auto = vpn.clone();
                    rt.spawn(async move {
                        v_auto.connect(payload).await;
                    });
                }
                let v_upd = vpn.clone();
                let upd_ch = linux_update_channel;
                rt.spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    v_upd.check_github_update_channel(true, &upd_ch).await;
                });
            } else {
                let opts = build_main_window_options(cx, false);
                let vpn_win = vpn.clone();
                let rt_win = rt.clone();
                let eq_win = event_queue.clone();
                let _ = gpui_kit::open_window(opts, cx, move |window, cx| {
                    cx.new(|cx| TachyonApp::new(vpn_win, rt_win, eq_win, true, window, cx))
                });
                cx.activate(true);
            }

            let vpn_bg = vpn.clone();
            let rt_bg = rt.clone();
            let eq_bg = event_queue.clone();
            let mut headless_fallback_since = if start_minimized {
                Some(std::time::Instant::now())
            } else {
                None
            };
            cx.spawn(async move |cx: &mut gpui::AsyncApp| {
                loop {
                    cx.background_executor()
                        .timer(std::time::Duration::from_millis(150))
                        .await;
                    let keep = cx.update(|cx| {
                        if !cx.windows().is_empty() {
                            headless_fallback_since = None;
                            return true;
                        }
                        if crate::tray::is_supported() {
                            headless_fallback_since = None;
                        }
                        let mut tray_events = Vec::new();
                        if let Ok(mut guard) = eq_bg.lock() {
                            let mut kept = Vec::with_capacity(guard.len());
                            for ev in guard.drain(..) {
                                if ev == "tray:show"
                                    || ev == "tray:toggle-vpn"
                                    || ev == "tray:toggle-autostart"
                                    || ev == "tray:exit"
                                    || ev.starts_with("vpn:")
                                {
                                    tray_events.push(ev);
                                } else {
                                    kept.push(ev);
                                }
                            }
                            *guard = kept;
                        }

                        for ev in tray_events {
                            if ev == "tray:exit" {
                                let v_disc = vpn_bg.clone();
                                rt_bg.block_on(async move {
                                    let _ = tokio::time::timeout(
                                        std::time::Duration::from_secs(3),
                                        v_disc.disconnect(),
                                    )
                                    .await;
                                });
                                crate::vpn::shutdown_linux_helper();
                                crate::vpn::shutdown_windows_session_helper();
                                crate::tray::shutdown();
                                cx.quit();
                                return false;
                            } else if ev == "tray:toggle-vpn" {
                                let snap = vpn_bg.runtime_snapshot();
                                let v_op = vpn_bg.clone();
                                if snap.status == "connected" || snap.status == "connecting" {
                                    rt_bg.spawn(async move {
                                        v_op.disconnect().await;
                                    });
                                } else {
                                    let payload = crate::state::PersistedState::load()
                                        .build_connect_payload(None);
                                    rt_bg.spawn(async move {
                                        v_op.connect(payload).await;
                                    });
                                }
                            } else if ev == "tray:toggle-autostart" {
                                let mut st = crate::state::PersistedState::load();
                                let next = !st.vpn_prefs.autostart;
                                st.vpn_prefs.autostart = next;
                                st.save();
                                crate::tray::set_autostart_state(next);
                                std::thread::spawn(move || {
                                    crate::set_autostart(next);
                                });
                            } else if ev.starts_with("vpn:") {
                                let snap = vpn_bg.runtime_snapshot();
                                let is_en = crate::state::PersistedState::load()
                                    .language
                                    .eq_ignore_ascii_case("en");
                                let vis = crate::tray::visual_state_from_runtime(
                                    &snap.status,
                                    !snap.last_error.is_empty(),
                                    snap.status == "connecting",
                                );
                                crate::tray::update_visual_status(vis, is_en);
                            } else if ev == "tray:show" && cx.windows().is_empty() {
                                headless_fallback_since = None;
                                let opts = build_main_window_options(cx, false);
                                let v_reopen = vpn_bg.clone();
                                let r_reopen = rt_bg.clone();
                                let e_reopen = eq_bg.clone();
                                let _ = gpui_kit::open_window(opts, cx, move |window, cx| {
                                    cx.new(|cx| {
                                        TachyonApp::new(
                                            v_reopen, r_reopen, e_reopen, false, window, cx,
                                        )
                                    })
                                });
                                cx.activate(true);
                            }
                        }

                        if cx.windows().is_empty()
                            && headless_fallback_since
                                .is_some_and(|t| t.elapsed() >= std::time::Duration::from_secs(3))
                            && !crate::tray::is_supported()
                        {
                            headless_fallback_since = None;
                            let opts = build_main_window_options(cx, false);
                            let v_reopen = vpn_bg.clone();
                            let r_reopen = rt_bg.clone();
                            let e_reopen = eq_bg.clone();
                            let _ = gpui_kit::open_window(opts, cx, move |window, cx| {
                                cx.new(|cx| {
                                    TachyonApp::new(v_reopen, r_reopen, e_reopen, false, window, cx)
                                })
                            });
                            cx.activate(true);
                        }
                        true
                    });
                    if !keep {
                        break;
                    }
                }
            })
            .detach();
        }
    });

    rt_exit.block_on(vpn_exit.disconnect());
    crate::ipc::cleanup_control_file_if_owned(&app_data_dir());
    crate::vpn::shutdown_linux_helper();
    crate::vpn::shutdown_windows_session_helper();
    crate::tray::shutdown();
}

#[cfg(target_os = "windows")]
fn attach_parent_console_for_cli() {
    unsafe extern "system" {
        fn AttachConsole(dwProcessId: u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn try_handle_cli_command(args: &[String]) -> Option<i32> {
    let mut cmd_name: Option<&str> = None;
    let mut json_mode = false;
    for arg in args.iter().skip(1) {
        if arg == "--json" {
            json_mode = true;
            continue;
        }
        if matches!(
            arg.as_str(),
            "status" | "toggle" | "flows" | "doctor" | "reload"
        ) && cmd_name.is_none()
        {
            cmd_name = Some(arg.as_str());
        }
    }
    let action = cmd_name?;
    #[cfg(target_os = "windows")]
    attach_parent_console_for_cli();

    let Ok(rt) = tokio::runtime::Runtime::new() else {
        eprintln!("Не удалось инициализировать runtime для CLI");
        return Some(1);
    };
    let res = rt.block_on(crate::ipc::send_control_command(
        &app_data_dir(),
        action,
        serde_json::Value::Null,
    ));
    match res {
        Ok(resp) => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_string())
                );
            } else if resp.ok {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp.data).unwrap_or_else(|_| "ok".to_string())
                );
            } else {
                eprintln!("Ошибка: {}", resp.error);
                return Some(1);
            }
            Some(if resp.ok { 0 } else { 1 })
        }
        Err(e) => {
            if json_mode {
                println!("{}", serde_json::json!({ "ok": false, "error": e }));
            } else {
                eprintln!("{e}");
            }
            Some(1)
        }
    }
}

async fn handle_control_ipc_action(vpn: &VpnManager, action: &str) -> crate::ipc::ControlResponse {
    match action {
        "status" => {
            let snap = vpn.runtime_snapshot();
            crate::ipc::ControlResponse {
                ok: true,
                data: serde_json::json!({
                    "status": snap.status,
                    "mode": snap.mode,
                    "last_error": snap.last_error,
                    "version": env!("CARGO_PKG_VERSION"),
                }),
                error: String::new(),
            }
        }
        "toggle" => {
            let snap = vpn.runtime_snapshot();
            if snap.status == "connected" || snap.status == "connecting" {
                vpn.disconnect().await;
                crate::ipc::ControlResponse {
                    ok: true,
                    data: serde_json::json!({ "action": "disconnected" }),
                    error: String::new(),
                }
            } else {
                let payload = crate::state::PersistedState::load().build_connect_payload(None);
                vpn.connect(payload).await;
                crate::ipc::ControlResponse {
                    ok: true,
                    data: serde_json::json!({ "action": "connect_started" }),
                    error: String::new(),
                }
            }
        }
        "reload" => {
            let payload = crate::state::PersistedState::load().build_connect_payload(None);
            vpn.connect(payload).await;
            crate::ipc::ControlResponse {
                ok: true,
                data: serde_json::json!({ "action": "reloaded" }),
                error: String::new(),
            }
        }
        "flows" => {
            let raw = vpn.get_connections_json().await;
            let data =
                serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({ "raw": raw }));
            crate::ipc::ControlResponse {
                ok: true,
                data,
                error: String::new(),
            }
        }
        "doctor" => {
            let snap = vpn.runtime_snapshot();
            let mem = vpn
                .memory_stats()
                .await
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
            let leak = vpn
                .leak_audit()
                .await
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
            let anom = vpn
                .fetch_anomalies()
                .await
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
            crate::ipc::ControlResponse {
                ok: true,
                data: serde_json::json!({
                    "status": snap.status,
                    "mode": snap.mode,
                    "last_error": snap.last_error,
                    "ssid": crate::network_utils::detect_current_wifi_ssid(),
                    "memory": mem,
                    "leak_audit": leak,
                    "anomalies": anom,
                }),
                error: String::new(),
            }
        }
        other => crate::ipc::ControlResponse {
            ok: false,
            data: serde_json::Value::Null,
            error: format!("Неизвестная IPC-команда: {other}"),
        },
    }
}

#[cfg(target_os = "macos")]
fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn escape_desktop_exec(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`")
        .replace('%', "%%");
    format!("\"{escaped}\"")
}

#[cfg(target_os = "windows")]
fn log_autostart_event(msg: &str) {
    use std::io::Write;
    let path = app_data_dir().join("autostart.log");
    if let Ok(meta) = fs::metadata(&path)
        && meta.len() > 32 * 1024
    {
        let _ = fs::remove_file(&path);
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "[{ts}] {msg}");
    }
}

#[cfg(any(target_os = "windows", test))]
fn clean_windows_exe_path(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        raw.into_owned()
    }
}

#[cfg(any(target_os = "windows", test))]
fn extract_windows_run_exe_from_command(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(quoted) = trimmed.strip_prefix('"') {
        let end = quoted.find('"')?;
        let path = quoted[..end].trim();
        if !path.is_empty() {
            return Some(path.to_string());
        }
        return None;
    }
    trimmed
        .split_whitespace()
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[cfg(any(target_os = "windows", test))]
fn is_windows_startup_approved_bytes(bytes: &[u8]) -> bool {
    let Some(&first_byte) = bytes.first() else {
        return true;
    };
    (first_byte & 1) == 0
}

#[cfg(any(target_os = "windows", test))]
fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn current_windows_user_id() -> Option<String> {
    let user = std::env::var("USERNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    let domain = std::env::var("USERDOMAIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match domain {
        Some(dom) => Some(format!("{dom}\\{user}")),
        None => Some(user),
    }
}

#[cfg(any(target_os = "windows", test))]
fn build_windows_autostart_task_xml(
    exe_path: &str,
    working_dir: &str,
    user_id: Option<&str>,
) -> String {
    let cmd = escape_xml_text(exe_path);
    let wd = escape_xml_text(working_dir);
    let uid_block = user_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("      <UserId>{}</UserId>\r\n", escape_xml_text(u)))
        .unwrap_or_default();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
  <Triggers>\r\n\
    <LogonTrigger>\r\n\
      <Enabled>true</Enabled>\r\n\
{uid_block}\
    </LogonTrigger>\r\n\
  </Triggers>\r\n\
  <Principals>\r\n\
    <Principal id=\"Author\">\r\n\
{uid_block}\
      <LogonType>InteractiveToken</LogonType>\r\n\
      <RunLevel>LeastPrivilege</RunLevel>\r\n\
    </Principal>\r\n\
  </Principals>\r\n\
  <Settings>\r\n\
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
    <AllowHardTerminate>true</AllowHardTerminate>\r\n\
    <StartWhenAvailable>true</StartWhenAvailable>\r\n\
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n\
    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
    <Enabled>true</Enabled>\r\n\
    <Hidden>false</Hidden>\r\n\
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
  </Settings>\r\n\
  <Actions Context=\"Author\">\r\n\
    <Exec>\r\n\
      <Command>{cmd}</Command>\r\n\
      <Arguments>--autostart</Arguments>\r\n\
      <WorkingDirectory>{wd}</WorkingDirectory>\r\n\
    </Exec>\r\n\
  </Actions>\r\n\
</Task>\r\n"
    )
}

#[cfg(target_os = "windows")]
mod win_autostart_reg {
    use core::ffi::c_void;

    pub const HKEY_CURRENT_USER: isize = -2147483647isize;
    pub const HKEY_LOCAL_MACHINE: isize = -2147483646isize;
    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_BINARY: u32 = 3;
    const REG_OPTION_NON_VOLATILE: u32 = 0;

    pub const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    pub const STARTUP_APPROVED_SUBKEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    pub const APPCOMPAT_LAYERS_SUBKEY: &str =
        r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";
    pub const VALUE_NAME: &str = "Tachyon";

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegCreateKeyExW(
            h_key: isize,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const c_void,
            phk_result: *mut isize,
            lpdw_disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            h_key: isize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> i32;
        fn RegSetValueExW(
            h_key: isize,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: isize,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegEnumValueW(
            h_key: isize,
            dw_index: u32,
            lp_value_name: *mut u16,
            lpcch_value_name: *mut u32,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegDeleteValueW(h_key: isize, lp_value_name: *const u16) -> i32;
        fn RegCloseKey(h_key: isize) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn set_sz(subkey: &str, name: &str, value: &str) -> i32 {
        let sk = to_wide(subkey);
        let vn = to_wide(name);
        let vw = to_wide(value);
        let mut hk: isize = 0;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sk.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hk,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return rc;
        }
        let rc2 = unsafe {
            RegSetValueExW(
                hk,
                vn.as_ptr(),
                0,
                REG_SZ,
                vw.as_ptr().cast::<u8>(),
                (vw.len() * 2) as u32,
            )
        };
        unsafe {
            let _ = RegCloseKey(hk);
        }
        rc2
    }

    pub fn set_binary(subkey: &str, name: &str, data: &[u8]) -> i32 {
        let sk = to_wide(subkey);
        let vn = to_wide(name);
        let mut hk: isize = 0;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sk.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hk,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return rc;
        }
        let rc2 = unsafe {
            RegSetValueExW(
                hk,
                vn.as_ptr(),
                0,
                REG_BINARY,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        unsafe {
            let _ = RegCloseKey(hk);
        }
        rc2
    }

    pub fn delete_value(subkey: &str, name: &str) {
        let sk = to_wide(subkey);
        let vn = to_wide(name);
        let mut hk: isize = 0;
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sk.as_ptr(), 0, KEY_WRITE, &mut hk) };
        if rc == 0 {
            unsafe {
                let _ = RegDeleteValueW(hk, vn.as_ptr());
                let _ = RegCloseKey(hk);
            }
        }
    }

    pub fn query_sz(subkey: &str, name: &str) -> Option<String> {
        let sk = to_wide(subkey);
        let vn = to_wide(name);
        let mut hk: isize = 0;
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sk.as_ptr(), 0, KEY_READ, &mut hk) } != 0 {
            return None;
        }
        let mut ty: u32 = 0;
        let mut len: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hk,
                vn.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                std::ptr::null_mut(),
                &mut len,
            )
        };
        if rc != 0 || len == 0 || !matches!(ty, REG_SZ | REG_EXPAND_SZ) {
            unsafe {
                let _ = RegCloseKey(hk);
            }
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let rc2 = unsafe {
            RegQueryValueExW(
                hk,
                vn.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        unsafe {
            let _ = RegCloseKey(hk);
        }
        if rc2 != 0 {
            return None;
        }
        let words: Vec<u16> = buf[..(len as usize).min(buf.len())]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .take_while(|&w| w != 0)
            .collect();
        Some(String::from_utf16_lossy(&words))
    }

    pub fn query_binary(subkey: &str, name: &str) -> Option<Vec<u8>> {
        let sk = to_wide(subkey);
        let vn = to_wide(name);
        let mut hk: isize = 0;
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sk.as_ptr(), 0, KEY_READ, &mut hk) } != 0 {
            return None;
        }
        let mut ty: u32 = 0;
        let mut len: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hk,
                vn.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                std::ptr::null_mut(),
                &mut len,
            )
        };
        if rc != 0 || len == 0 || ty != REG_BINARY {
            unsafe {
                let _ = RegCloseKey(hk);
            }
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let rc2 = unsafe {
            RegQueryValueExW(
                hk,
                vn.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        unsafe {
            let _ = RegCloseKey(hk);
        }
        if rc2 != 0 {
            return None;
        }
        buf.truncate(len as usize);
        Some(buf)
    }

    pub fn enum_sz_values(root_key: isize, subkey: &str) -> Vec<(String, String)> {
        const ERROR_MORE_DATA: i32 = 234;
        let sk = to_wide(subkey);
        let mut hk: isize = 0;
        if unsafe { RegOpenKeyExW(root_key, sk.as_ptr(), 0, KEY_READ, &mut hk) } != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut idx: u32 = 0;
        let mut name_cap: usize = 1024;
        let mut data_cap: usize = 2048;
        loop {
            let mut name_buf = vec![0u16; name_cap];
            let mut data_buf = vec![0u8; data_cap];
            let mut name_len = name_cap as u32;
            let mut data_len = data_cap as u32;
            let mut ty: u32 = 0;
            let rc = unsafe {
                RegEnumValueW(
                    hk,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    &mut ty,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if rc == ERROR_MORE_DATA {
                if name_cap < 32_768 && data_cap < 65_536 {
                    name_cap *= 2;
                    data_cap *= 2;
                    continue;
                }
                idx = idx.saturating_add(1);
                continue;
            }
            if rc != 0 {
                break;
            }
            idx = idx.saturating_add(1);
            if !matches!(ty, REG_SZ | REG_EXPAND_SZ) {
                continue;
            }
            let name_words = &name_buf[..(name_len as usize).min(name_buf.len())];
            let name = String::from_utf16_lossy(name_words);
            let bytes = &data_buf[..(data_len as usize).min(data_buf.len())];
            let words: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .take_while(|&w| w != 0)
                .collect();
            let val = String::from_utf16_lossy(&words);
            out.push((name, val));
        }
        unsafe {
            let _ = RegCloseKey(hk);
        }
        out
    }
}

#[cfg(target_os = "windows")]
const AUTOSTART_TASK_NAME: &str = "TachyonAutostart";

#[cfg(target_os = "windows")]
fn has_windows_autostart_task() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    Command::new("schtasks")
        .args(["/Query", "/TN", AUTOSTART_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(target_os = "windows")]
fn sync_windows_autostart_task(clean_exe: &str, working_dir: &str, enable: bool) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if enable {
        let user_id = current_windows_user_id();
        let xml = build_windows_autostart_task_xml(clean_exe, working_dir, user_id.as_deref());
        let mut utf16le_bytes = Vec::with_capacity(2 + xml.len() * 2);
        utf16le_bytes.extend_from_slice(&[0xFF, 0xFE]);
        for u in xml.encode_utf16() {
            utf16le_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let tmp_xml = std::env::temp_dir().join(format!("tachyon_task_{}.xml", std::process::id()));
        if fs::write(&tmp_xml, &utf16le_bytes).is_ok() {
            let res = Command::new("schtasks")
                .args(["/Create", "/TN", AUTOSTART_TASK_NAME, "/XML"])
                .arg(&tmp_xml)
                .arg("/F")
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            let _ = fs::remove_file(&tmp_xml);
            match res {
                Ok(o) if !o.status.success() => log_autostart_event(&format!(
                    "schtasks /Create failed status={:?} stderr={}",
                    o.status.code(),
                    String::from_utf8_lossy(&o.stderr).trim()
                )),
                Err(e) => log_autostart_event(&format!("schtasks /Create spawn error: {e}")),
                _ => {}
            }
        }
    } else {
        let _ = Command::new("schtasks")
            .args(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

pub fn set_autostart_for_exe(exe: &std::path::Path, enable: bool) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let autostart_dir = std::path::PathBuf::from(home)
                .join(".config")
                .join("autostart");
            let _ = fs::create_dir_all(&autostart_dir);
            let desktop_file = autostart_dir.join("tachyon-desktop.desktop");
            let legacy_desktop_file = autostart_dir.join("tachyon.desktop");
            if enable {
                let exec_field = escape_desktop_exec(&exe.to_string_lossy());
                let content = format!(
                    "[Desktop Entry]\nType=Application\nName=Tachyon\nExec={exec_field} --autostart\nIcon=tachyon-desktop\nTerminal=false\nCategories=Network;VPN;\n"
                );
                let _ = fs::write(desktop_file, content);
                let _ = fs::remove_file(legacy_desktop_file);
            } else {
                let _ = fs::remove_file(desktop_file);
                let _ = fs::remove_file(legacy_desktop_file);
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let agents_dir = std::path::PathBuf::from(home)
                .join("Library")
                .join("LaunchAgents");
            let _ = fs::create_dir_all(&agents_dir);
            let plist_file = agents_dir.join("io.tachyon.desktop.plist");
            if enable {
                let exe_xml = escape_xml(&exe.to_string_lossy());
                let content = format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.tachyon.desktop</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe_xml}</string>
        <string>--autostart</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
"#
                );
                let _ = fs::write(plist_file, content);
            } else {
                let _ = fs::remove_file(plist_file);
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if enable {
            let clean = clean_windows_exe_path(exe);
            let working_dir = exe.parent().map(clean_windows_exe_path).unwrap_or_default();
            let val = format!("\"{clean}\" --autostart");
            let rc_run = win_autostart_reg::set_sz(
                win_autostart_reg::RUN_SUBKEY,
                win_autostart_reg::VALUE_NAME,
                &val,
            );
            // Explicitly approve the entry in StartupApproved (Windows 10/11 reads byte 0 == 0x02).
            let approved_bytes = [0x02u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let rc_app = win_autostart_reg::set_binary(
                win_autostart_reg::STARTUP_APPROVED_SUBKEY,
                win_autostart_reg::VALUE_NAME,
                &approved_bytes,
            );
            if rc_run != 0 || rc_app != 0 {
                log_autostart_event(&format!("registry set rc_run={rc_run} rc_app={rc_app}"));
            }
            sync_windows_autostart_task(&clean, &working_dir, true);
        } else {
            win_autostart_reg::delete_value(
                win_autostart_reg::RUN_SUBKEY,
                win_autostart_reg::VALUE_NAME,
            );
            sync_windows_autostart_task("", "", false);
        }
    }
}

#[cfg(target_os = "windows")]
fn repair_windows_autostart_if_needed(pref_enabled: bool) {
    if !pref_enabled {
        return;
    }
    if let Some(app_bytes) = win_autostart_reg::query_binary(
        win_autostart_reg::STARTUP_APPROVED_SUBKEY,
        win_autostart_reg::VALUE_NAME,
    ) && !is_windows_startup_approved_bytes(&app_bytes)
    {
        return;
    }

    let Ok(cur_exe) = std::env::current_exe() else {
        return;
    };
    let clean_cur = clean_windows_exe_path(&cur_exe);
    let run_needs_repair = match win_autostart_reg::query_sz(
        win_autostart_reg::RUN_SUBKEY,
        win_autostart_reg::VALUE_NAME,
    ) {
        Some(cmd) => match extract_windows_run_exe_from_command(&cmd) {
            Some(path) => {
                !std::path::Path::new(&path).exists()
                    || !path.eq_ignore_ascii_case(&clean_cur)
                    || !cmd.contains("--autostart")
            }
            None => true,
        },
        None => true,
    };
    let approved_missing = win_autostart_reg::query_binary(
        win_autostart_reg::STARTUP_APPROVED_SUBKEY,
        win_autostart_reg::VALUE_NAME,
    )
    .is_none();
    if run_needs_repair || approved_missing {
        set_autostart_for_exe(&cur_exe, true);
    } else if !has_windows_autostart_task() {
        let working_dir = cur_exe
            .parent()
            .map(clean_windows_exe_path)
            .unwrap_or_default();
        sync_windows_autostart_task(&clean_cur, &working_dir, true);
    }
}

pub fn set_autostart(enable: bool) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    set_autostart_for_exe(&exe, enable);
}

pub fn is_autostart_enabled() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var("HOME").ok().is_some_and(|home| {
            let dir = std::path::PathBuf::from(home)
                .join(".config")
                .join("autostart");
            dir.join("tachyon-desktop.desktop").exists() || dir.join("tachyon.desktop").exists()
        })
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("HOME").ok().is_some_and(|home| {
            std::path::PathBuf::from(home)
                .join("Library")
                .join("LaunchAgents")
                .join("io.tachyon.desktop.plist")
                .exists()
        })
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(app_bytes) = win_autostart_reg::query_binary(
            win_autostart_reg::STARTUP_APPROVED_SUBKEY,
            win_autostart_reg::VALUE_NAME,
        ) && !is_windows_startup_approved_bytes(&app_bytes)
        {
            return false;
        }
        let run_ok = win_autostart_reg::query_sz(
            win_autostart_reg::RUN_SUBKEY,
            win_autostart_reg::VALUE_NAME,
        )
        .and_then(|cmd| extract_windows_run_exe_from_command(&cmd))
        .is_some_and(|exe_path| std::path::Path::new(&exe_path).exists());
        run_ok || has_windows_autostart_task()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutostartDiagnostic {
    pub registered: bool,
    pub run_ok: bool,
    pub task_ok: bool,
    pub runasadmin_conflict: bool,
    pub conflict_exe_path: Option<String>,
    pub last_task_result: Option<u32>,
    pub last_attempt_failed: bool,
    pub detail: Option<String>,
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub fn parse_appcompat_has_runasadmin(val: &str) -> bool {
    val.split_whitespace().any(|tok| {
        tok.trim_start_matches(['~', '^', '#'])
            .eq_ignore_ascii_case("RUNASADMIN")
    })
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub fn parse_schtasks_last_result(stdout: &str) -> Option<u32> {
    for line in stdout.lines() {
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim().trim_start_matches('\u{FEFF}').to_lowercase();
        if key != "last result" && key != "последний результат" {
            continue;
        }
        let Some(tok) = raw_val.split_whitespace().next() else {
            continue;
        };
        if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
            if let Ok(code) = u32::from_str_radix(hex, 16) {
                return Some(code);
            }
        } else if tok.starts_with('-') {
            if let Ok(signed) = tok.parse::<i32>() {
                return Some(signed as u32);
            }
        } else if let Ok(unsigned) = tok.parse::<u32>() {
            return Some(unsigned);
        }
    }
    None
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub fn classify_autostart_last_result(code: u32) -> bool {
    !matches!(code, 0 | 0x0004_1300 | 0x0004_1301 | 0x0004_1303)
}

#[cfg(any(target_os = "windows", test))]
fn normalize_windows_compat_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = if let Some(unc) = trimmed.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(s) = trimmed.strip_prefix(r"\\?\") {
        s.to_string()
    } else {
        trimmed.to_string()
    };
    stripped.replace('/', "\\").to_lowercase()
}

#[cfg(any(target_os = "windows", test))]
fn find_runasadmin_conflict(candidates: &[String], entries: &[(String, String)]) -> Option<String> {
    let norm_candidates: Vec<String> = candidates
        .iter()
        .map(|p| normalize_windows_compat_path(p))
        .filter(|p| !p.is_empty())
        .collect();
    for (entry_path, flags) in entries {
        if !parse_appcompat_has_runasadmin(flags) {
            continue;
        }
        let norm_entry = normalize_windows_compat_path(entry_path);
        if norm_candidates.iter().any(|c| c == &norm_entry) {
            return Some(
                clean_windows_exe_path(std::path::Path::new(entry_path.trim())).replace('/', "\\"),
            );
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn decode_windows_cli_output(bytes: &[u8]) -> String {
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            dw_flags: u32,
            lp_multi_byte_str: *const u8,
            cb_multi_byte: i32,
            lp_wide_char_str: *mut u16,
            cch_wide_char: i32,
        ) -> i32;
    }
    let decode_cp = |cp: u32| -> Option<String> {
        let in_len = i32::try_from(bytes.len()).ok()?;
        if in_len == 0 {
            return Some(String::new());
        }
        let needed =
            unsafe { MultiByteToWideChar(cp, 0, bytes.as_ptr(), in_len, std::ptr::null_mut(), 0) };
        if needed <= 0 {
            return None;
        }
        let mut wide = vec![0u16; needed as usize];
        let written = unsafe {
            MultiByteToWideChar(cp, 0, bytes.as_ptr(), in_len, wide.as_mut_ptr(), needed)
        };
        if written <= 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&wide[..written as usize]))
    };

    const CP_OEMCP: u32 = 1;
    const CP_ACP: u32 = 0;
    if let Some(oem) = decode_cp(CP_OEMCP) {
        let low = oem.to_lowercase();
        if low.contains("last result") || low.contains("последний результат") {
            return oem;
        }
        if let Some(acp) = decode_cp(CP_ACP) {
            let low_acp = acp.to_lowercase();
            if low_acp.contains("last result") || low_acp.contains("последний результат")
            {
                return acp;
            }
        }
        return oem;
    }
    String::from_utf8_lossy(bytes).into_owned()
}

#[allow(dead_code)]
pub fn diagnose_windows_autostart() -> AutostartDiagnostic {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let startup_approved = win_autostart_reg::query_binary(
            win_autostart_reg::STARTUP_APPROVED_SUBKEY,
            win_autostart_reg::VALUE_NAME,
        )
        .is_none_or(|bytes| is_windows_startup_approved_bytes(&bytes));

        let run_exe = win_autostart_reg::query_sz(
            win_autostart_reg::RUN_SUBKEY,
            win_autostart_reg::VALUE_NAME,
        )
        .and_then(|cmd| extract_windows_run_exe_from_command(&cmd));
        let run_ok = startup_approved
            && run_exe
                .as_deref()
                .is_some_and(|exe_path| std::path::Path::new(exe_path).exists());

        let (task_ok, last_task_result) = match Command::new("schtasks")
            .args(["/Query", "/TN", AUTOSTART_TASK_NAME, "/FO", "LIST", "/V"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(out) if out.status.success() => {
                let text = decode_windows_cli_output(&out.stdout);
                (true, parse_schtasks_last_result(&text))
            }
            _ => (false, None),
        };
        let last_attempt_failed = last_task_result.is_some_and(classify_autostart_last_result);

        let mut candidates = Vec::new();
        if let Ok(cur_exe) = std::env::current_exe() {
            candidates.push(clean_windows_exe_path(&cur_exe));
            if let Ok(canon) = std::fs::canonicalize(&cur_exe) {
                candidates.push(clean_windows_exe_path(&canon));
            }
        }
        if let Some(ref exe_path) = run_exe {
            candidates.push(clean_windows_exe_path(std::path::Path::new(exe_path)));
        }

        let hkcu_entries = win_autostart_reg::enum_sz_values(
            win_autostart_reg::HKEY_CURRENT_USER,
            win_autostart_reg::APPCOMPAT_LAYERS_SUBKEY,
        );
        let hklm_entries = win_autostart_reg::enum_sz_values(
            win_autostart_reg::HKEY_LOCAL_MACHINE,
            win_autostart_reg::APPCOMPAT_LAYERS_SUBKEY,
        );
        let conflict_exe_path = find_runasadmin_conflict(&candidates, &hkcu_entries)
            .or_else(|| find_runasadmin_conflict(&candidates, &hklm_entries));
        let runasadmin_conflict = conflict_exe_path.is_some();
        let registered = startup_approved && (run_ok || task_ok);

        let detail = if runasadmin_conflict {
            let path_display = conflict_exe_path.as_deref().unwrap_or("");
            match last_task_result {
                Some(code) if last_attempt_failed => {
                    if code == 0x8007_02E4 {
                        Some(format!(
                            "RUNASADMIN compatibility flag is set for {path_display}; scheduled autostart failed with 0x800702E4 (elevation required)"
                        ))
                    } else {
                        Some(format!(
                            "RUNASADMIN compatibility flag is set for {path_display}; scheduled autostart failed with 0x{code:08X}"
                        ))
                    }
                }
                _ => Some(format!(
                    "RUNASADMIN compatibility flag is set for {path_display}; silent autostart can fail with 0x800702E4 while Run as administrator is enabled"
                )),
            }
        } else if last_attempt_failed {
            last_task_result.map(|code| {
                if code == 0x8007_02E4 {
                    "Scheduled autostart task last failed with 0x800702E4 (elevation required)"
                        .to_string()
                } else {
                    format!("Scheduled autostart task last failed with 0x{code:08X}")
                }
            })
        } else {
            None
        };

        AutostartDiagnostic {
            registered,
            run_ok,
            task_ok,
            runasadmin_conflict,
            conflict_exe_path,
            last_task_result,
            last_attempt_failed,
            detail,
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        AutostartDiagnostic {
            registered: is_autostart_enabled(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_windows_autostart_task_xml, classify_autostart_last_result, clean_windows_exe_path,
        extract_windows_run_exe_from_command, extract_windows_run_exe_path,
        find_runasadmin_conflict, is_autostart_launch, is_windows_startup_approved,
        is_windows_startup_approved_bytes, parse_appcompat_has_runasadmin,
        parse_schtasks_last_result, should_start_minimized,
    };

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn start_minimized_respects_pref_cli_and_incoming_uri() {
        assert!(!should_start_minimized(false, &args(&["tachyon"]), false));
        assert!(should_start_minimized(true, &args(&["tachyon"]), false));
        assert!(should_start_minimized(
            false,
            &args(&["tachyon", "--minimized"]),
            false
        ));
        assert!(should_start_minimized(
            false,
            &args(&["tachyon", "--start-minimized"]),
            false
        ));
        assert!(!should_start_minimized(
            true,
            &args(&["tachyon", "vless://abc"]),
            true
        ));
        assert!(should_start_minimized(
            false,
            &args(&["tachyon", "--minimized", "vless://abc"]),
            true
        ));
    }

    #[test]
    fn autostart_helpers_parse_flags_and_registry_outputs() {
        assert!(!is_autostart_launch(&args(&["tachyon"])));
        assert!(is_autostart_launch(&args(&["tachyon", "--autostart"])));

        let quoted = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n    Tachyon    REG_SZ    \"C:\\Program Files\\Tachyon\\Tachyon.exe\" --autostart\r\n";
        assert_eq!(
            extract_windows_run_exe_path(quoted).as_deref(),
            Some(r"C:\Program Files\Tachyon\Tachyon.exe")
        );
        assert_eq!(
            extract_windows_run_exe_from_command(
                "\"C:\\Program Files\\Tachyon\\Tachyon.exe\" --autostart"
            )
            .as_deref(),
            Some(r"C:\Program Files\Tachyon\Tachyon.exe")
        );

        let unquoted = "    Tachyon    REG_EXPAND_SZ    C:\\Tachyon\\tachyon.exe\r\n";
        assert_eq!(
            extract_windows_run_exe_path(unquoted).as_deref(),
            Some(r"C:\Tachyon\tachyon.exe")
        );
        assert_eq!(extract_windows_run_exe_path(""), None);

        assert!(is_windows_startup_approved(
            "    Tachyon    REG_BINARY    020000000000000000000000\r\n"
        ));
        assert!(is_windows_startup_approved(
            "    Tachyon    REG_BINARY    060000000000000000000000\r\n"
        ));
        assert!(!is_windows_startup_approved(
            "    Tachyon    REG_BINARY    0300000091E2A7DC01\r\n"
        ));
        assert!(is_windows_startup_approved(""));

        assert!(is_windows_startup_approved_bytes(&[0x02, 0, 0, 0]));
        assert!(is_windows_startup_approved_bytes(&[0x06, 0, 0, 0]));
        assert!(!is_windows_startup_approved_bytes(&[0x01, 0, 0, 0]));
        assert!(!is_windows_startup_approved_bytes(&[0x03, 0, 0, 0]));
        assert!(is_windows_startup_approved_bytes(&[]));

        assert_eq!(
            clean_windows_exe_path(std::path::Path::new(
                r"\\?\C:\Program Files\Tachyon\Tachyon.exe"
            )),
            r"C:\Program Files\Tachyon\Tachyon.exe"
        );
        assert_eq!(
            clean_windows_exe_path(std::path::Path::new(r"\\?\UNC\srv\share\Tachyon.exe")),
            r"\\srv\share\Tachyon.exe"
        );

        let xml = build_windows_autostart_task_xml(
            r"C:\Program Files\Tachyon & Co\Tachyon.exe",
            r"C:\Program Files\Tachyon & Co",
            Some(r"DESKTOP-WIN10\User & Admin"),
        );
        assert!(xml.contains("<LogonTrigger>"));
        assert!(xml.contains("<UserId>DESKTOP-WIN10\\User &amp; Admin</UserId>"));
        assert_eq!(xml.matches("<UserId>").count(), 2);
        assert!(xml.contains("C:\\Program Files\\Tachyon &amp; Co\\Tachyon.exe"));
        assert!(xml.contains("<Arguments>--autostart</Arguments>"));
        assert!(
            xml.contains(
                "<WorkingDirectory>C:\\Program Files\\Tachyon &amp; Co</WorkingDirectory>"
            )
        );
    }

    #[test]
    fn appcompat_runasadmin_parser_matches_tokens_and_paths() {
        assert!(parse_appcompat_has_runasadmin("~ RUNASADMIN"));
        assert!(parse_appcompat_has_runasadmin("RUNASADMIN"));
        assert!(parse_appcompat_has_runasadmin("~ runasadmin HIGHDPIAWARE"));
        assert!(parse_appcompat_has_runasadmin("~RUNASADMIN"));
        assert!(!parse_appcompat_has_runasadmin("WIN8RTM HIGHDPIAWARE"));
        assert!(!parse_appcompat_has_runasadmin("RUNASADMIN_EXTRA"));
        assert!(!parse_appcompat_has_runasadmin(""));

        let candidates = vec![r"C:\Program Files\Tachyon\Tachyon.exe".to_string()];
        let entries = vec![
            (r"C:\Other\App.exe".to_string(), "~ RUNASADMIN".to_string()),
            (
                r"\\?\c:/program files/tachyon/tachyon.exe".to_string(),
                "~ RUNASADMIN HIGHDPIAWARE".to_string(),
            ),
        ];
        assert_eq!(
            find_runasadmin_conflict(&candidates, &entries).as_deref(),
            Some(r"c:\program files\tachyon\tachyon.exe")
        );
        assert_eq!(
            find_runasadmin_conflict(
                &candidates,
                &[(
                    r"C:\Program Files\Tachyon\Tachyon.exe".to_string(),
                    "HIGHDPIAWARE".to_string()
                )]
            ),
            None
        );
    }

    #[test]
    fn schtasks_last_result_parser_and_classifier_handle_en_ru_and_formats() {
        let en_zero = "TaskName: \\TachyonAutostart\r\nLast Result:                          0\r\n";
        assert_eq!(parse_schtasks_last_result(en_zero), Some(0));

        let en_signed = "Last Result:                          -2147024156\r\n";
        assert_eq!(parse_schtasks_last_result(en_signed), Some(0x8007_02E4));

        let en_unsigned = "Last Result:                          2147943140\r\n";
        assert_eq!(parse_schtasks_last_result(en_unsigned), Some(0x8007_02E4));

        let en_hex = "Last Result:                          0x800702E4\r\n";
        assert_eq!(parse_schtasks_last_result(en_hex), Some(0x8007_02E4));

        let ru_signed = "Имя задачи: \\TachyonAutostart\r\nПоследний результат:                  -2147024156\r\n";
        assert_eq!(parse_schtasks_last_result(ru_signed), Some(0x8007_02E4));

        let ru_hex = "Последний результат:                  0x800702e4\r\n";
        assert_eq!(parse_schtasks_last_result(ru_hex), Some(0x8007_02E4));

        let ru_not_run = "Последний результат:                  267011\r\n";
        assert_eq!(parse_schtasks_last_result(ru_not_run), Some(0x0004_1303));

        assert_eq!(parse_schtasks_last_result("Last Result: N/A\r\n"), None);

        assert!(!classify_autostart_last_result(0));
        assert!(!classify_autostart_last_result(0x0004_1300));
        assert!(!classify_autostart_last_result(0x0004_1301));
        assert!(!classify_autostart_last_result(0x0004_1303));
        assert!(classify_autostart_last_result(0x8007_02E4));
        assert!(classify_autostart_last_result(1));
    }
}
