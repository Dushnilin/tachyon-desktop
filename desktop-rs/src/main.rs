#![cfg_attr(windows, windows_subsystem = "windows")]

extern crate gpui_kit as gpui;

mod backup;
mod desync_gen;
mod http;
mod icons;
mod ipc;
mod network_utils;
mod privacy;
mod qr;
mod state;
mod theme;
mod tray;
mod ui;
mod ui_extras;
mod vpn;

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
        if PREFIXES.iter().any(|p| low.starts_with(p)) {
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

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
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

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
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
    repair_windows_autostart_if_needed(initial_state.vpn_prefs.autostart);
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
    #[cfg(target_os = "linux")]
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
            if start_minimized && let Ok(handle) = win_res {
                let _ = handle.0.update(cx, |_, window, _| window.minimize_window());
            }
            #[cfg(not(target_os = "macos"))]
            let _ = win_res;

            if !start_minimized {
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
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if enable {
            let val = format!("\"{}\" --autostart", exe.display());
            let _ = Command::new("reg")
                .args([
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "Tachyon",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &val,
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("reg")
                .args([
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                    "/v",
                    "Tachyon",
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        } else {
            let _ = Command::new("reg")
                .args([
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "Tachyon",
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
    }
}

#[cfg(target_os = "windows")]
fn repair_windows_autostart_if_needed(pref_enabled: bool) {
    if !pref_enabled {
        return;
    }
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let approved = Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "/v",
            "Tachyon",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if let Ok(a) = approved
        && a.status.success()
        && !is_windows_startup_approved(&String::from_utf8_lossy(&a.stdout))
    {
        return;
    }

    let Ok(cur_exe) = std::env::current_exe() else {
        return;
    };
    let out = Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "Tachyon",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let needs_repair = match out {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            match extract_windows_run_exe_path(&stdout) {
                Some(path) => {
                    !std::path::Path::new(&path).exists()
                        || !path.eq_ignore_ascii_case(&cur_exe.to_string_lossy())
                        || !stdout.contains("--autostart")
                }
                None => true,
            }
        }
        _ => true,
    };
    if needs_repair {
        set_autostart_for_exe(&cur_exe, true);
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
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "Tachyon",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let Ok(o) = out else {
            return false;
        };
        if !o.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&o.stdout);
        let Some(exe_path) = extract_windows_run_exe_path(&stdout) else {
            return false;
        };
        if !std::path::Path::new(&exe_path).exists() {
            return false;
        }
        let approved = Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                "/v",
                "Tachyon",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if let Ok(a) = approved
            && a.status.success()
        {
            return is_windows_startup_approved(&String::from_utf8_lossy(&a.stdout));
        }
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{
        extract_windows_run_exe_path, is_autostart_launch, is_windows_startup_approved,
        should_start_minimized,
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
    }
}
