//! Network path snapshot diffing, event debouncing, and OS network/wake monitoring.
//!
//! Callbacks only enqueue events into a channel — they never start or stop the VPN directly.

use std::net::IpAddr;
use std::time::Duration;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkSnapshot {
    pub interface: Option<String>,
    pub gateways: Vec<IpAddr>,
    pub local_ips: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
    pub path_available: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkChangeKind {
    NoChange,
    RouteLost,
    RouteRestored,
    RouteChanged,
    DnsOnlyChanged,
    WakeVerify,
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "windows", test)),
    allow(dead_code)
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkEvent {
    pub snapshot: NetworkSnapshot,
    pub wake: bool,
}

impl NetworkSnapshot {
    /// Normalizes gateway and local IP order (sorted & deduplicated) while preserving
    /// meaningful DNS server priority order (deduplicating only repeated addresses).
    pub fn normalized(&self) -> Self {
        let interface = self
            .interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_own_tunnel_interface(s))
            .map(str::to_string);

        let mut gateways = self.gateways.clone();
        gateways.sort();
        gateways.dedup();

        let mut local_ips = self.local_ips.clone();
        local_ips.sort();
        local_ips.dedup();

        let mut dns_servers = Vec::with_capacity(self.dns_servers.len());
        for ip in &self.dns_servers {
            if !dns_servers.contains(ip) {
                dns_servers.push(*ip);
            }
        }

        let has_external_path =
            self.path_available && (interface.is_some() || !gateways.is_empty());

        Self {
            interface,
            gateways,
            local_ips,
            dns_servers,
            path_available: has_external_path,
        }
    }
}

/// Returns `true` for virtual tunnel interfaces created by local VPN/TUN engines
/// so changes on our own `utun` / `tun` / `wintun` interface never trigger reconnect loops.
pub fn is_own_tunnel_interface(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    low.starts_with("utun")
        || low.starts_with("tun")
        || low.starts_with("tachyon")
        || low.starts_with("wintun")
        || low.starts_with("wg")
        || low.starts_with("awg")
        || low.starts_with("fptn")
}

/// Compares two external network snapshots to classify what actually changed.
pub fn diff_snapshots(
    prev: Option<&NetworkSnapshot>,
    next_raw: &NetworkSnapshot,
    wake: bool,
) -> NetworkChangeKind {
    let next = next_raw.normalized();
    if !next.path_available {
        return match prev.map(NetworkSnapshot::normalized) {
            Some(p) if !p.path_available => NetworkChangeKind::NoChange,
            _ => NetworkChangeKind::RouteLost,
        };
    }

    let Some(prev_norm) = prev.map(NetworkSnapshot::normalized) else {
        return if wake {
            NetworkChangeKind::WakeVerify
        } else {
            NetworkChangeKind::RouteRestored
        };
    };

    if !prev_norm.path_available {
        return NetworkChangeKind::RouteRestored;
    }

    let route_changed = prev_norm.interface != next.interface
        || prev_norm.gateways != next.gateways
        || prev_norm.local_ips != next.local_ips;
    if route_changed {
        return NetworkChangeKind::RouteChanged;
    }

    if wake {
        return NetworkChangeKind::WakeVerify;
    }

    if prev_norm.dns_servers != next.dns_servers {
        return NetworkChangeKind::DnsOnlyChanged;
    }

    NetworkChangeKind::NoChange
}

/// Coalesces rapid OS route / DNS / wake notifications over a short stabilization window
/// (1–2 seconds) into a single merged `NetworkEvent`.
#[cfg_attr(not(test), allow(dead_code))]
pub struct NetworkEventDebouncer {
    window: Duration,
    pending: Option<(u64, NetworkEvent)>,
}

#[cfg_attr(not(test), allow(dead_code))]
impl NetworkEventDebouncer {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            pending: None,
        }
    }

    pub fn push(&mut self, now_ms: u64, mut ev: NetworkEvent) {
        if let Some((_, prev)) = &self.pending {
            ev.wake = ev.wake || prev.wake;
        }
        self.pending = Some((now_ms.saturating_add(self.window.as_millis() as u64), ev));
    }

    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.pending.as_ref().map(|(due, _)| *due)
    }

    pub fn poll_ready(&mut self, now_ms: u64) -> Option<NetworkEvent> {
        let (due, _) = self.pending.as_ref()?;
        if now_ms >= *due {
            self.pending.take().map(|(_, ev)| ev)
        } else {
            None
        }
    }
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScutilKeyOutput {
    pub status_code: Option<i32>,
    pub stdout: String,
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "windows", test)),
    allow(dead_code)
)]
#[derive(Clone, Debug, Default)]
pub struct SnapshotTracker {
    last_valid: Option<NetworkSnapshot>,
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "windows", test)),
    allow(dead_code)
)]
impl SnapshotTracker {
    pub fn new(initial: Option<NetworkSnapshot>) -> Self {
        Self {
            last_valid: initial.map(|s| s.normalized()),
        }
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub fn last_valid(&self) -> Option<&NetworkSnapshot> {
        self.last_valid.as_ref()
    }

    pub fn apply_sample(
        &mut self,
        sample: Result<NetworkSnapshot, String>,
        wake: bool,
    ) -> Option<NetworkEvent> {
        match sample {
            Ok(snap) => {
                let norm = snap.normalized();
                let changed = wake || self.last_valid.as_ref() != Some(&norm);
                self.last_valid = Some(norm.clone());
                if changed {
                    Some(NetworkEvent {
                        snapshot: norm,
                        wake,
                    })
                } else {
                    None
                }
            }
            Err(err) => {
                eprintln!("[tachyon-netmon] {}", sanitize_netmon_error(&err));
                if wake {
                    self.last_valid.as_ref().map(|prev| NetworkEvent {
                        snapshot: prev.clone(),
                        wake: true,
                    })
                } else {
                    None
                }
            }
        }
    }
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "windows", test)),
    allow(dead_code)
)]
fn sanitize_netmon_error(raw: &str) -> String {
    let mut out = String::new();
    for word in raw.split_whitespace() {
        let low = word.to_ascii_lowercase();
        if low.contains("://") || low.contains("token=") || low.contains("secret=") {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        if out.len() >= 160 {
            break;
        }
    }
    if out.is_empty() {
        "scutil_error".to_string()
    } else {
        out
    }
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn check_scutil_key_output(
    key: &str,
    res: Result<ScutilKeyOutput, String>,
) -> Result<String, String> {
    match res {
        Ok(out) => {
            if out.status_code == Some(0) {
                Ok(out.stdout)
            } else {
                let code = out
                    .status_code
                    .map_or_else(|| "signal".to_string(), |c| c.to_string());
                Err(format!("scutil key={key} exit={code}"))
            }
        }
        Err(_) => Err(format!("scutil key={key} exit=io")),
    }
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn parse_scutil_ip(raw: &str) -> Option<IpAddr> {
    let clean = raw.trim().split('%').next().unwrap_or(raw).trim();
    clean.parse::<IpAddr>().ok()
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn parse_macos_scutil_results(
    ipv4: Result<ScutilKeyOutput, String>,
    ipv6: Result<ScutilKeyOutput, String>,
    dns: Result<ScutilKeyOutput, String>,
    ifconfig_stdout: Option<&str>,
) -> Result<NetworkSnapshot, String> {
    let ipv4_out = check_scutil_key_output("State:/Network/Global/IPv4", ipv4)?;
    let ipv6_out = check_scutil_key_output("State:/Network/Global/IPv6", ipv6)?;
    let dns_out = check_scutil_key_output("State:/Network/Global/DNS", dns)?;

    let mut snap = NetworkSnapshot::default();

    for out in [ipv4_out, ipv6_out] {
        for line in out.lines() {
            let trimmed = line.trim();
            if trimmed == "No such key" {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k == "PrimaryInterface" && !is_own_tunnel_interface(v) && !v.is_empty() {
                    if snap.interface.is_none() {
                        snap.interface = Some(v.to_string());
                    }
                    snap.path_available = true;
                } else if k == "Router"
                    && let Some(ip) = parse_scutil_ip(v)
                {
                    snap.gateways.push(ip);
                    snap.path_available = true;
                }
            }
        }
    }

    for line in dns_out.lines() {
        let trimmed = line.trim();
        if trimmed == "No such key" {
            continue;
        }
        if let Some((_, v)) = trimmed.split_once(':')
            && let Some(ip) = parse_scutil_ip(v)
        {
            snap.dns_servers.push(ip);
        }
    }

    if snap.interface.is_some()
        && let Some(text) = ifconfig_stdout
    {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("inet ")
                && let Some(tok) = rest.split_whitespace().next()
                && let Ok(ip) = tok.parse::<IpAddr>()
            {
                snap.local_ips.push(ip);
            } else if let Some(rest) = trimmed.strip_prefix("inet6 ")
                && let Some(tok) = rest.split_whitespace().next()
                && let Some(ip) = parse_scutil_ip(tok)
                && !matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80)
            {
                snap.local_ips.push(ip);
            }
        }
    }

    Ok(snap.normalized())
}

#[cfg(target_os = "macos")]
fn spawn_scutil_command() -> std::io::Result<std::process::Child> {
    use std::process::{Command, Stdio};

    let make = |prog: &str| {
        let mut cmd = Command::new(prog);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        cmd
    };

    match make("/usr/sbin/scutil").spawn() {
        Ok(child) => Ok(child),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => make("scutil").spawn(),
        Err(e) => Err(e),
    }
}

#[cfg(target_os = "macos")]
fn run_scutil_show(key: &str) -> Result<ScutilKeyOutput, String> {
    use std::io::Write;

    let mut child = spawn_scutil_command().map_err(|_| format!("scutil key={key} exit=io"))?;
    if let Some(mut stdin) = child.stdin.take() {
        if writeln!(stdin, "show {key}").is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("scutil key={key} exit=io"));
        }
    } else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("scutil key={key} exit=io"));
    }

    let output = child
        .wait_with_output()
        .map_err(|_| format!("scutil key={key} exit=io"))?;

    Ok(ScutilKeyOutput {
        status_code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
    })
}

#[cfg(target_os = "macos")]
fn run_ifconfig(iface: &str) -> Option<String> {
    use std::process::Command;

    let out = match Command::new("/sbin/ifconfig").arg(iface).output() {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Command::new("ifconfig").arg(iface).output().ok()?
        }
        Err(_) => return None,
    };
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "macos")]
pub fn collect_macos_network_snapshot_result() -> Result<NetworkSnapshot, String> {
    let ipv4 = run_scutil_show("State:/Network/Global/IPv4");
    let ipv6 = run_scutil_show("State:/Network/Global/IPv6");
    let dns = run_scutil_show("State:/Network/Global/DNS");

    let prelim = parse_macos_scutil_results(ipv4.clone(), ipv6.clone(), dns.clone(), None)?;
    let Some(ref iface) = prelim.interface else {
        return Ok(prelim);
    };

    if let Some(ifconfig_text) = run_ifconfig(iface) {
        parse_macos_scutil_results(ipv4, ipv6, dns, Some(&ifconfig_text))
    } else {
        Ok(prelim)
    }
}

#[cfg(target_os = "macos")]
#[allow(dead_code)]
pub fn collect_macos_network_snapshot() -> NetworkSnapshot {
    collect_macos_network_snapshot_result().unwrap_or_default()
}

#[cfg(target_os = "macos")]
enum RawMonitorSignal {
    Sample {
        result: Result<NetworkSnapshot, String>,
        wake: bool,
    },
    WakeSignal,
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WinInterfaceSample {
    pub luid: u64,
    pub alias: String,
    pub description: String,
    pub if_type: u32,
    pub oper_up: bool,
    pub metric_v4: u32,
    pub metric_v6: u32,
    pub local_ips: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WinDefaultRouteSample {
    pub interface_luid: u64,
    pub next_hop: IpAddr,
    pub metric: u32,
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn is_windows_usable_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local() && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback() && !v6.is_unspecified() && !is_link_local && !v6.is_multicast()
        }
    }
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn is_windows_usable_dns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local(),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            // Filter default Windows site-local IPv6 DNS placeholders (`fec0:0:0:ffff::/64`).
            let is_fec0_placeholder =
                segs[0] == 0xfec0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0xffff;
            !v6.is_loopback() && !v6.is_unspecified() && !is_link_local && !is_fec0_placeholder
        }
    }
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub fn build_windows_network_snapshot(
    interfaces: &[WinInterfaceSample],
    default_routes: &[WinDefaultRouteSample],
) -> NetworkSnapshot {
    use std::collections::HashMap;

    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

    let mut active_ifaces: HashMap<u64, &WinInterfaceSample> = HashMap::new();
    for iface in interfaces {
        if !iface.oper_up || iface.if_type == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        if is_own_tunnel_interface(&iface.alias) || is_own_tunnel_interface(&iface.description) {
            continue;
        }
        active_ifaces.insert(iface.luid, iface);
    }

    let mut best: Option<(u32, u8, u64, &WinInterfaceSample)> = None;
    let mut valid_routes: Vec<&WinDefaultRouteSample> = Vec::new();
    for route in default_routes {
        if route.next_hop.is_unspecified() {
            continue;
        }
        let Some(iface) = active_ifaces.get(&route.interface_luid).copied() else {
            continue;
        };
        valid_routes.push(route);
        let iface_metric = if route.next_hop.is_ipv4() {
            iface.metric_v4
        } else {
            iface.metric_v6
        };
        let total_metric = route.metric.saturating_add(iface_metric);
        let family_rank = u8::from(route.next_hop.is_ipv6());
        let key = (total_metric, family_rank, iface.luid);
        if best.is_none_or(|(bm, bf, bl, _)| key < (bm, bf, bl)) {
            best = Some((key.0, key.1, key.2, iface));
        }
    }

    let Some((_, _, best_luid, best_iface)) = best else {
        return NetworkSnapshot::default();
    };

    let mut gateways = Vec::new();
    for route in &valid_routes {
        if route.interface_luid == best_luid {
            gateways.push(route.next_hop);
        }
    }
    for route in &valid_routes {
        if route.interface_luid != best_luid {
            gateways.push(route.next_hop);
        }
    }

    let local_ips: Vec<IpAddr> = best_iface
        .local_ips
        .iter()
        .copied()
        .filter(|ip| is_windows_usable_local_ip(*ip))
        .collect();
    let dns_servers: Vec<IpAddr> = best_iface
        .dns_servers
        .iter()
        .copied()
        .filter(|ip| is_windows_usable_dns_ip(*ip))
        .collect();
    let iface_name = if !best_iface.alias.trim().is_empty() {
        best_iface.alias.trim().to_string()
    } else {
        best_iface.description.trim().to_string()
    };

    NetworkSnapshot {
        interface: (!iface_name.is_empty()).then_some(iface_name),
        gateways,
        local_ips,
        dns_servers,
        path_available: true,
    }
    .normalized()
}

#[cfg(target_os = "macos")]
mod macos_power {
    use core::ffi::{c_long, c_void};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    use super::RawMonitorSignal;

    type IoObject = u32;
    type IoConnect = IoObject;
    type IoService = IoObject;
    type IoNotificationPortRef = *mut c_void;
    type CfRunLoopSourceRef = *mut c_void;
    type CfRunLoopRef = *mut c_void;
    type CfStringRef = *const c_void;

    const K_IO_MESSAGE_CAN_SYSTEM_SLEEP: u32 = 0xE000_0270;
    const K_IO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xE000_0280;
    const K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON: u32 = 0xE000_0300;

    type IoServiceInterestCallback = unsafe extern "C" fn(
        refcon: *mut c_void,
        service: IoService,
        message_type: u32,
        message_argument: *mut c_void,
    );

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IORegisterForSystemPower(
            refcon: *mut c_void,
            the_port_ref: *mut IoNotificationPortRef,
            callback: IoServiceInterestCallback,
            notifier: *mut IoObject,
        ) -> IoConnect;
        fn IODeregisterForSystemPower(notifier: *mut IoObject) -> i32;
        fn IOAllowPowerChange(kernel_port: IoConnect, notification_id: c_long) -> i32;
        fn IONotificationPortGetRunLoopSource(notify: IoNotificationPortRef) -> CfRunLoopSourceRef;
        fn IONotificationPortDestroy(notify: IoNotificationPortRef);
        fn IOServiceClose(connect: IoConnect) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFRunLoopDefaultMode: CfStringRef;
        fn CFRunLoopGetCurrent() -> CfRunLoopRef;
        fn CFRunLoopAddSource(rl: CfRunLoopRef, source: CfRunLoopSourceRef, mode: CfStringRef);
        fn CFRunLoopRemoveSource(rl: CfRunLoopRef, source: CfRunLoopSourceRef, mode: CfStringRef);
        fn CFRunLoopRun();
        fn CFRunLoopStop(rl: CfRunLoopRef);
    }

    struct PowerObserverCtx {
        root_port: AtomicU32,
        raw_tx: tokio::sync::mpsc::UnboundedSender<RawMonitorSignal>,
    }

    #[derive(Clone, Copy)]
    struct SendCfRunLoop(CfRunLoopRef);

    // SAFETY: CoreFoundation `CFRunLoopStop` is thread-safe for a live run loop reference.
    unsafe impl Send for SendCfRunLoop {}

    pub struct PowerObserverStopGuard {
        stopped: Arc<AtomicBool>,
        run_loop: Arc<Mutex<Option<SendCfRunLoop>>>,
    }

    impl PowerObserverStopGuard {
        pub fn stop(&self) {
            self.stopped.store(true, Ordering::Release);
            if let Ok(mut guard) = self.run_loop.lock()
                && let Some(rl) = guard.take()
            {
                unsafe {
                    CFRunLoopStop(rl.0);
                }
            }
        }
    }

    impl Drop for PowerObserverStopGuard {
        fn drop(&mut self) {
            self.stop();
        }
    }

    unsafe extern "C" fn power_callback(
        refcon: *mut c_void,
        _service: IoService,
        message_type: u32,
        message_argument: *mut c_void,
    ) {
        if refcon.is_null() {
            return;
        }
        let ctx = unsafe { &*(refcon.cast::<PowerObserverCtx>()) };
        match message_type {
            K_IO_MESSAGE_CAN_SYSTEM_SLEEP | K_IO_MESSAGE_SYSTEM_WILL_SLEEP => {
                let port = ctx.root_port.load(Ordering::Acquire);
                if port != 0 {
                    #[allow(clippy::unnecessary_cast)]
                    let notification_id = (message_argument as isize) as c_long;
                    unsafe {
                        let _ = IOAllowPowerChange(port, notification_id);
                    }
                }
            }
            K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON => {
                if ctx.raw_tx.send(RawMonitorSignal::WakeSignal).is_err() {
                    unsafe {
                        CFRunLoopStop(CFRunLoopGetCurrent());
                    }
                }
            }
            _ => {}
        }
    }

    pub fn spawn_power_observer(
        raw_tx: tokio::sync::mpsc::UnboundedSender<RawMonitorSignal>,
    ) -> PowerObserverStopGuard {
        let stopped = Arc::new(AtomicBool::new(false));
        let run_loop = Arc::new(Mutex::new(None));
        let stopped_bg = Arc::clone(&stopped);
        let run_loop_bg = Arc::clone(&run_loop);

        let _ = std::thread::Builder::new()
            .name("tachyon-macos-power".to_string())
            .spawn(move || {
                let ctx_ptr = Box::into_raw(Box::new(PowerObserverCtx {
                    root_port: AtomicU32::new(0),
                    raw_tx,
                }));
                let mut notify_port: IoNotificationPortRef = std::ptr::null_mut();
                let mut notifier: IoObject = 0;

                let root_port = unsafe {
                    IORegisterForSystemPower(
                        ctx_ptr.cast::<c_void>(),
                        &mut notify_port,
                        power_callback,
                        &mut notifier,
                    )
                };
                if root_port == 0 || notify_port.is_null() {
                    if !notify_port.is_null() {
                        unsafe {
                            IONotificationPortDestroy(notify_port);
                        }
                    }
                    unsafe {
                        drop(Box::from_raw(ctx_ptr));
                    }
                    return;
                }

                unsafe {
                    (*ctx_ptr).root_port.store(root_port, Ordering::Release);
                }

                let source = unsafe { IONotificationPortGetRunLoopSource(notify_port) };
                if source.is_null() {
                    unsafe {
                        let _ = IODeregisterForSystemPower(&mut notifier);
                        IONotificationPortDestroy(notify_port);
                        let _ = IOServiceClose(root_port);
                        drop(Box::from_raw(ctx_ptr));
                    }
                    return;
                }

                let rl = unsafe { CFRunLoopGetCurrent() };
                unsafe {
                    CFRunLoopAddSource(rl, source, kCFRunLoopDefaultMode);
                }

                let should_run = if let Ok(mut guard) = run_loop_bg.lock() {
                    if stopped_bg.load(Ordering::Acquire) {
                        false
                    } else {
                        *guard = Some(SendCfRunLoop(rl));
                        true
                    }
                } else {
                    false
                };

                if should_run {
                    unsafe {
                        CFRunLoopRun();
                    }
                }

                if let Ok(mut guard) = run_loop_bg.lock() {
                    *guard = None;
                }

                unsafe {
                    CFRunLoopRemoveSource(rl, source, kCFRunLoopDefaultMode);
                    let _ = IODeregisterForSystemPower(&mut notifier);
                    IONotificationPortDestroy(notify_port);
                    let _ = IOServiceClose(root_port);
                    drop(Box::from_raw(ctx_ptr));
                }
            });

        PowerObserverStopGuard { stopped, run_loop }
    }
}

#[cfg(target_os = "macos")]
fn epoch_millis_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Spawns a macOS background observer watching `SCDynamicStore` global network/DNS keys
/// and system wake events, coalescing bursts over a 1.5 s window before enqueueing events.
#[cfg(target_os = "macos")]
pub fn spawn_macos_network_monitor(
    tx: tokio::sync::mpsc::UnboundedSender<NetworkEvent>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        let (raw_tx, mut raw_rx) = tokio::sync::mpsc::unbounded_channel::<RawMonitorSignal>();
        let last_iokit_wake_epoch_ms = Arc::new(AtomicU64::new(0));

        let initial_ok = tokio::task::spawn_blocking(collect_macos_network_snapshot_result)
            .await
            .ok()
            .and_then(Result::ok);
        let mut tracker = SnapshotTracker::new(initial_ok);

        // 1. SCDynamicStore watcher via `scutil` notification keys (IPv4 / IPv6 / DNS)
        let sc_tx = raw_tx.clone();
        std::thread::Builder::new()
            .name("tachyon-macos-netmon".to_string())
            .spawn(move || {
                use std::io::{BufRead, BufReader, Write};

                loop {
                    let mut child = match spawn_scutil_command() {
                        Ok(c) => c,
                        Err(_) => {
                            std::thread::sleep(Duration::from_secs(5));
                            if sc_tx.is_closed() {
                                return;
                            }
                            continue;
                        }
                    };
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = writeln!(stdin, "n.add State:/Network/Global/IPv4");
                        let _ = writeln!(stdin, "n.add State:/Network/Global/IPv6");
                        let _ = writeln!(stdin, "n.add State:/Network/Global/DNS");
                        let _ = writeln!(stdin, "n.watch");
                        let _ = stdin.flush();
                        // Keep stdin open while reading stdout lines
                        if let Some(stdout) = child.stdout.take() {
                            let reader = BufReader::new(stdout);
                            for line in reader.lines() {
                                let Ok(line) = line else {
                                    break;
                                };
                                if line.contains("notification") || line.contains("State:/Network/")
                                {
                                    let res = collect_macos_network_snapshot_result();
                                    if sc_tx
                                        .send(RawMonitorSignal::Sample {
                                            result: res,
                                            wake: false,
                                        })
                                        .is_err()
                                    {
                                        let _ = child.kill();
                                        let _ = child.wait();
                                        return;
                                    }
                                }
                            }
                        }
                        drop(stdin);
                    }
                    let _ = child.wait();
                    if sc_tx.is_closed() {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
            })
            .ok();

        // 2. Primary IOKit system sleep/wake observer on a dedicated CFRunLoopRun thread
        let _power_guard = macos_power::spawn_power_observer(raw_tx.clone());

        // 3. Fallback wall-clock jump (>= 10s) and periodic poll
        let poll_tx = raw_tx.clone();
        let iokit_ts_poll = Arc::clone(&last_iokit_wake_epoch_ms);
        tokio::spawn(async move {
            let mut last_wall = std::time::SystemTime::now();
            loop {
                tokio::time::sleep(Duration::from_secs(3)).await;
                if poll_tx.is_closed() {
                    break;
                }
                let now_wall = std::time::SystemTime::now();
                let wall_delta = now_wall.duration_since(last_wall).unwrap_or_default();
                last_wall = now_wall;
                let jumped = wall_delta >= Duration::from_secs(10);
                let recent_iokit = {
                    let prev_wake = iokit_ts_poll.load(Ordering::Acquire);
                    prev_wake > 0 && epoch_millis_now().saturating_sub(prev_wake) < 5_000
                };
                let woke_from_sleep = jumped && !recent_iokit;
                let res = tokio::task::spawn_blocking(collect_macos_network_snapshot_result)
                    .await
                    .unwrap_or_else(|_| Err("scutil key=join exit=panic".to_string()));
                if poll_tx
                    .send(RawMonitorSignal::Sample {
                        result: res,
                        wake: woke_from_sleep,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });

        // 4. Debounce coalescer (1.5 s window)
        let mut pending: Option<NetworkEvent> = None;
        let debounce = Duration::from_millis(1500);
        let timer = tokio::time::sleep(Duration::from_secs(86400));
        tokio::pin!(timer);

        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                sig = raw_rx.recv() => {
                    let Some(sig) = sig else {
                        break;
                    };
                    match sig {
                        RawMonitorSignal::WakeSignal => {
                            last_iokit_wake_epoch_ms.store(epoch_millis_now(), Ordering::Release);
                            let wake_tx = raw_tx.clone();
                            tokio::spawn(async move {
                                let res = tokio::task::spawn_blocking(collect_macos_network_snapshot_result)
                                    .await
                                    .unwrap_or_else(|_| Err("scutil key=join exit=panic".to_string()));
                                let _ = wake_tx.send(RawMonitorSignal::Sample {
                                    result: res,
                                    wake: true,
                                });
                            });
                        }
                        RawMonitorSignal::Sample { result, wake } => {
                            if let Some(mut ev) = tracker.apply_sample(result, wake) {
                                if let Some(prev) = pending.take() {
                                    ev.wake = ev.wake || prev.wake;
                                }
                                pending = Some(ev);
                                timer.as_mut().reset(tokio::time::Instant::now() + debounce);
                            }
                        }
                    }
                }
                _ = &mut timer, if pending.is_some() => {
                    if let Some(ev) = pending.take()
                        && tx.send(ev).is_err()
                    {
                        break;
                    }
                    timer.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(86400));
                }
            }
        }
    });
}

#[cfg(target_os = "windows")]
mod windows_netmon {
    use core::ffi::c_void;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, HANDLE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetIfTable2, GetIpForwardTable2,
        GetIpInterfaceTable, GetUnicastIpAddressTable, IP_ADAPTER_ADDRESSES_LH, MIB_IF_TABLE2,
        MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE,
        MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
        NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
    };

    use super::{
        NetworkEvent, SnapshotTracker, WinDefaultRouteSample, WinInterfaceSample,
        build_windows_network_snapshot,
    };

    struct MibTableGuard<T>(*mut T);

    impl<T> Drop for MibTableGuard<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FreeMibTable(self.0.cast::<c_void>());
                }
            }
        }
    }

    struct NotifyCtx {
        tx: tokio::sync::mpsc::UnboundedSender<()>,
    }

    struct MibNotifyGuard {
        handles: Vec<isize>,
        ctx_ptr: *mut NotifyCtx,
    }

    // `Notify*Change2` handles and `Arc<NotifyCtx>` are thread-agnostic and
    // safely cancelled/freed on whichever worker thread drops the guard.
    unsafe impl Send for MibNotifyGuard {}

    impl Drop for MibNotifyGuard {
        fn drop(&mut self) {
            for raw in self.handles.drain(..) {
                if raw != 0 {
                    unsafe {
                        let _ = CancelMibChangeNotify2(raw as HANDLE);
                    }
                }
            }
            if !self.ctx_ptr.is_null() {
                unsafe {
                    drop(Arc::from_raw(self.ctx_ptr));
                }
                self.ctx_ptr = std::ptr::null_mut();
            }
        }
    }

    fn register_mib_notifications(tx: tokio::sync::mpsc::UnboundedSender<()>) -> MibNotifyGuard {
        let ctx = Arc::new(NotifyCtx { tx });
        let ctx_ptr = Arc::into_raw(ctx) as *mut NotifyCtx;
        let mut handles = Vec::with_capacity(3);

        let mut h_route: HANDLE = std::ptr::null_mut();
        if unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(on_route_change),
                ctx_ptr.cast::<c_void>(),
                0,
                &mut h_route,
            )
        } == NO_ERROR
            && !h_route.is_null()
        {
            handles.push(h_route as isize);
        }

        let mut h_iface: HANDLE = std::ptr::null_mut();
        if unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_interface_change),
                ctx_ptr.cast::<c_void>(),
                0,
                &mut h_iface,
            )
        } == NO_ERROR
            && !h_iface.is_null()
        {
            handles.push(h_iface as isize);
        }

        let mut h_addr: HANDLE = std::ptr::null_mut();
        if unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(on_unicast_change),
                ctx_ptr.cast::<c_void>(),
                0,
                &mut h_addr,
            )
        } == NO_ERROR
            && !h_addr.is_null()
        {
            handles.push(h_addr as isize);
        }

        MibNotifyGuard { handles, ctx_ptr }
    }

    unsafe extern "system" fn on_route_change(
        caller_context: *const c_void,
        _row: *const MIB_IPFORWARD_ROW2,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if !caller_context.is_null() {
            let ctx = unsafe { &*(caller_context as *const NotifyCtx) };
            let _ = ctx.tx.send(());
        }
    }

    unsafe extern "system" fn on_interface_change(
        caller_context: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if !caller_context.is_null() {
            let ctx = unsafe { &*(caller_context as *const NotifyCtx) };
            let _ = ctx.tx.send(());
        }
    }

    unsafe extern "system" fn on_unicast_change(
        caller_context: *const c_void,
        _row: *const MIB_UNICASTIPADDRESS_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if !caller_context.is_null() {
            let ctx = unsafe { &*(caller_context as *const NotifyCtx) };
            let _ = ctx.tx.send(());
        }
    }

    fn decode_utf16_nul(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    unsafe fn decode_sockaddr_inet(addr: &SOCKADDR_INET) -> Option<IpAddr> {
        let family = unsafe { addr.si_family };
        if family == AF_INET {
            let raw = unsafe { addr.Ipv4.sin_addr.S_un.S_addr };
            Some(IpAddr::V4(Ipv4Addr::from(
                u32::from_ne_bytes(raw.to_ne_bytes()).to_be(),
            )))
        } else if family == AF_INET6 {
            let octets = unsafe { addr.Ipv6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        } else {
            None
        }
    }

    unsafe fn decode_sockaddr_ptr(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        let family = unsafe { (*sa).sa_family };
        if family == AF_INET {
            let v4 = unsafe { &*(sa as *const SOCKADDR_IN) };
            let octets = unsafe { v4.sin_addr.S_un.S_addr.to_ne_bytes() };
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        } else if family == AF_INET6 {
            let v6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
            let octets = unsafe { v6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        } else {
            None
        }
    }

    pub fn collect_windows_network_snapshot_result() -> Result<super::NetworkSnapshot, String> {
        let mut if_table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let rc = unsafe { GetIfTable2(&mut if_table_ptr) };
        if rc != NO_ERROR || if_table_ptr.is_null() {
            return Err(format!("GetIfTable2 error={rc}"));
        }
        let _if_guard = MibTableGuard(if_table_ptr);

        let mut iface_map: HashMap<u64, WinInterfaceSample> = HashMap::new();
        let if_count = unsafe { (*if_table_ptr).NumEntries as usize };
        let if_rows =
            unsafe { std::slice::from_raw_parts((*if_table_ptr).Table.as_ptr(), if_count) };
        for row in if_rows {
            let luid = unsafe { row.InterfaceLuid.Value };
            iface_map.insert(
                luid,
                WinInterfaceSample {
                    luid,
                    alias: decode_utf16_nul(&row.Alias),
                    description: decode_utf16_nul(&row.Description),
                    if_type: row.Type,
                    oper_up: row.OperStatus == IfOperStatusUp,
                    metric_v4: 0,
                    metric_v6: 0,
                    local_ips: Vec::new(),
                    dns_servers: Vec::new(),
                },
            );
        }

        let mut ip_if_ptr: *mut MIB_IPINTERFACE_TABLE = std::ptr::null_mut();
        let rc_ipif = unsafe { GetIpInterfaceTable(AF_UNSPEC, &mut ip_if_ptr) };
        if rc_ipif == NO_ERROR && !ip_if_ptr.is_null() {
            let _ipif_guard = MibTableGuard(ip_if_ptr);
            let count = unsafe { (*ip_if_ptr).NumEntries as usize };
            let rows = unsafe { std::slice::from_raw_parts((*ip_if_ptr).Table.as_ptr(), count) };
            for row in rows {
                let luid = unsafe { row.InterfaceLuid.Value };
                if let Some(entry) = iface_map.get_mut(&luid) {
                    if row.Family == AF_INET {
                        entry.metric_v4 = row.Metric;
                    } else if row.Family == AF_INET6 {
                        entry.metric_v6 = row.Metric;
                    }
                }
            }
        }

        let mut uni_ptr: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        let rc_uni = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut uni_ptr) };
        if rc_uni == NO_ERROR && !uni_ptr.is_null() {
            let _uni_guard = MibTableGuard(uni_ptr);
            let count = unsafe { (*uni_ptr).NumEntries as usize };
            let rows = unsafe { std::slice::from_raw_parts((*uni_ptr).Table.as_ptr(), count) };
            for row in rows {
                let luid = unsafe { row.InterfaceLuid.Value };
                if let Some(entry) = iface_map.get_mut(&luid)
                    && let Some(ip) = unsafe { decode_sockaddr_inet(&row.Address) }
                {
                    entry.local_ips.push(ip);
                }
            }
        }

        // Collect per-adapter DNS server list via GetAdaptersAddresses.
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
        let mut buf_len: u32 = 16 * 1024;
        for _ in 0..3 {
            let mut buf = vec![0u8; buf_len as usize];
            let rc_aa = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    flags,
                    std::ptr::null(),
                    buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut buf_len,
                )
            };
            if rc_aa == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if rc_aa == NO_ERROR {
                let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
                while !cur.is_null() {
                    let adapter = unsafe { &*cur };
                    let luid = unsafe { adapter.Luid.Value };
                    if let Some(entry) = iface_map.get_mut(&luid) {
                        let mut dns = adapter.FirstDnsServerAddress;
                        while !dns.is_null() {
                            let dns_ref = unsafe { &*dns };
                            if let Some(ip) =
                                unsafe { decode_sockaddr_ptr(dns_ref.Address.lpSockaddr) }
                            {
                                entry.dns_servers.push(ip);
                            }
                            dns = dns_ref.Next;
                        }
                    }
                    cur = adapter.Next;
                }
            }
            break;
        }

        let mut fwd_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let rc_fwd = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut fwd_ptr) };
        if rc_fwd != NO_ERROR || fwd_ptr.is_null() {
            return Err(format!("GetIpForwardTable2 error={rc_fwd}"));
        }
        let _fwd_guard = MibTableGuard(fwd_ptr);
        let fwd_count = unsafe { (*fwd_ptr).NumEntries as usize };
        let fwd_rows = unsafe { std::slice::from_raw_parts((*fwd_ptr).Table.as_ptr(), fwd_count) };
        let mut default_routes = Vec::new();
        for row in fwd_rows {
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            let luid = unsafe { row.InterfaceLuid.Value };
            if let Some(next_hop) = unsafe { decode_sockaddr_inet(&row.NextHop) } {
                default_routes.push(WinDefaultRouteSample {
                    interface_luid: luid,
                    next_hop,
                    metric: row.Metric,
                });
            }
        }

        let interfaces: Vec<WinInterfaceSample> = iface_map.into_values().collect();
        Ok(build_windows_network_snapshot(&interfaces, &default_routes))
    }

    pub fn spawn_windows_network_monitor(
        tx: tokio::sync::mpsc::UnboundedSender<NetworkEvent>,
        mut stop_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        tokio::spawn(async move {
            let (sig_tx, mut sig_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
            let initial_ok = tokio::task::spawn_blocking(collect_windows_network_snapshot_result)
                .await
                .ok()
                .and_then(Result::ok);
            let mut tracker = SnapshotTracker::new(initial_ok);

            let _notify_guard = register_mib_notifications(sig_tx.clone());

            let mut pending: Option<NetworkEvent> = None;
            let debounce = Duration::from_millis(1500);
            let debounce_timer = tokio::time::sleep(Duration::from_secs(86400));
            tokio::pin!(debounce_timer);
            let mut poll_tick = tokio::time::interval(Duration::from_secs(3));
            poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_wall = std::time::SystemTime::now();

            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    ev = sig_rx.recv() => {
                        if ev.is_none() {
                            break;
                        }
                        let res = tokio::task::spawn_blocking(collect_windows_network_snapshot_result)
                            .await
                            .unwrap_or_else(|_| Err("iphlpapi join=panic".to_string()));
                        if let Some(mut net_ev) = tracker.apply_sample(res, false) {
                            if let Some(prev) = pending.take() {
                                net_ev.wake = net_ev.wake || prev.wake;
                            }
                            pending = Some(net_ev);
                            debounce_timer.as_mut().reset(tokio::time::Instant::now() + debounce);
                        }
                    }
                    _ = poll_tick.tick() => {
                        let now_wall = std::time::SystemTime::now();
                        let wall_delta = now_wall.duration_since(last_wall).unwrap_or_default();
                        last_wall = now_wall;
                        let wake = wall_delta >= Duration::from_secs(10);
                        let res = tokio::task::spawn_blocking(collect_windows_network_snapshot_result)
                            .await
                            .unwrap_or_else(|_| Err("iphlpapi join=panic".to_string()));
                        if let Some(mut net_ev) = tracker.apply_sample(res, wake) {
                            if let Some(prev) = pending.take() {
                                net_ev.wake = net_ev.wake || prev.wake;
                            }
                            pending = Some(net_ev);
                            debounce_timer.as_mut().reset(tokio::time::Instant::now() + debounce);
                        }
                    }
                    _ = &mut debounce_timer, if pending.is_some() => {
                        if let Some(net_ev) = pending.take()
                            && tx.send(net_ev).is_err()
                        {
                            break;
                        }
                        debounce_timer.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(86400));
                    }
                }
            }
        });
    }
}

#[cfg(target_os = "windows")]
pub fn spawn_windows_network_monitor(
    tx: tokio::sync::mpsc::UnboundedSender<NetworkEvent>,
    stop_rx: tokio::sync::watch::Receiver<bool>,
) {
    windows_netmon::spawn_windows_network_monitor(tx, stop_rx);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn normalizes_routes_filters_own_utun_and_preserves_dns_priority() {
        let raw = NetworkSnapshot {
            interface: Some("utun4".to_string()),
            gateways: vec![ip4(192, 168, 1, 1)],
            local_ips: vec![ip4(192, 168, 1, 50), ip4(192, 168, 1, 10)],
            dns_servers: vec![ip4(9, 9, 9, 9), ip4(1, 1, 1, 1), ip4(9, 9, 9, 9)],
            path_available: true,
        };
        let norm = raw.normalized();
        assert_eq!(norm.interface, None);
        assert_eq!(
            norm.local_ips,
            vec![ip4(192, 168, 1, 10), ip4(192, 168, 1, 50)]
        );
        assert_eq!(norm.dns_servers, vec![ip4(9, 9, 9, 9), ip4(1, 1, 1, 1)]);
    }

    #[test]
    fn diff_detects_bssid_noop_dns_only_route_change_and_wake() {
        let base = NetworkSnapshot {
            interface: Some("en0".to_string()),
            gateways: vec![ip4(192, 168, 1, 1)],
            local_ips: vec![ip4(192, 168, 1, 20)],
            dns_servers: vec![ip4(1, 1, 1, 1)],
            path_available: true,
        };

        // BSSID change with identical external route & DNS -> NoChange
        assert_eq!(
            diff_snapshots(Some(&base), &base, false),
            NetworkChangeKind::NoChange
        );

        // Wake with identical IP & gateway -> WakeVerify
        assert_eq!(
            diff_snapshots(Some(&base), &base, true),
            NetworkChangeKind::WakeVerify
        );

        // DNS-only change -> DnsOnlyChanged (no TUN restart)
        let mut dns_changed = base.clone();
        dns_changed.dns_servers = vec![ip4(8, 8, 8, 8)];
        assert_eq!(
            diff_snapshots(Some(&base), &dns_changed, false),
            NetworkChangeKind::DnsOnlyChanged
        );

        // Same en0 interface, new IP + gateway (Wi-Fi -> phone hotspot) -> RouteChanged
        let mut hotspot = base.clone();
        hotspot.gateways = vec![ip4(172, 20, 10, 1)];
        hotspot.local_ips = vec![ip4(172, 20, 10, 4)];
        assert_eq!(
            diff_snapshots(Some(&base), &hotspot, false),
            NetworkChangeKind::RouteChanged
        );

        // IPv6-only gateway loss -> RouteLost, then return -> RouteRestored
        let offline = NetworkSnapshot::default();
        assert_eq!(
            diff_snapshots(Some(&base), &offline, false),
            NetworkChangeKind::RouteLost
        );
        assert_eq!(
            diff_snapshots(Some(&offline), &offline, true),
            NetworkChangeKind::NoChange
        );
        let v6_back = NetworkSnapshot {
            interface: Some("en0".to_string()),
            gateways: vec![IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))],
            local_ips: vec![],
            dns_servers: vec![],
            path_available: true,
        };
        assert_eq!(
            diff_snapshots(Some(&offline), &v6_back, false),
            NetworkChangeKind::RouteRestored
        );
    }

    #[test]
    fn debouncer_coalesces_bursts_and_preserves_wake_flag() {
        let mut deb = NetworkEventDebouncer::new(Duration::from_millis(1500));
        let snap1 = NetworkSnapshot {
            interface: Some("en0".to_string()),
            gateways: vec![ip4(192, 168, 1, 1)],
            local_ips: vec![ip4(192, 168, 1, 20)],
            dns_servers: vec![ip4(1, 1, 1, 1)],
            path_available: true,
        };
        let mut snap2 = snap1.clone();
        snap2.gateways = vec![ip4(172, 20, 10, 1)];

        deb.push(
            1000,
            NetworkEvent {
                snapshot: snap1,
                wake: true,
            },
        );
        deb.push(
            1600,
            NetworkEvent {
                snapshot: snap2.clone(),
                wake: false,
            },
        );
        assert_eq!(deb.next_deadline_ms(), Some(3100));
        assert!(deb.poll_ready(3099).is_none());
        let merged = deb.poll_ready(3100).expect("coalesced event");
        assert!(merged.wake);
        assert_eq!(merged.snapshot, snap2);
    }

    #[test]
    fn macos_scutil_exit_64_preserves_last_valid_snapshot_without_route_lost() {
        let wifi = NetworkSnapshot {
            interface: Some("en0".to_string()),
            gateways: vec![ip4(192, 168, 1, 1)],
            local_ips: vec![ip4(192, 168, 1, 20)],
            dns_servers: vec![ip4(1, 1, 1, 1)],
            path_available: true,
        };
        let mut tracker = SnapshotTracker::new(Some(wifi.clone()));

        let parsed = parse_macos_scutil_results(
            Ok(ScutilKeyOutput {
                status_code: Some(64),
                stdout: String::new(),
            }),
            Ok(ScutilKeyOutput {
                status_code: Some(0),
                stdout: "  No such key\n".to_string(),
            }),
            Ok(ScutilKeyOutput {
                status_code: Some(0),
                stdout: "  No such key\n".to_string(),
            }),
            None,
        );
        let err = parsed.as_ref().expect_err("exit 64 must return Err");
        assert!(err.contains("State:/Network/Global/IPv4"));
        assert!(err.contains("exit=64"));

        assert!(tracker.apply_sample(parsed.clone(), false).is_none());
        assert_eq!(tracker.last_valid(), Some(&wifi));
        assert_eq!(
            diff_snapshots(Some(&wifi), tracker.last_valid().unwrap(), false),
            NetworkChangeKind::NoChange
        );

        let wake_ev = tracker
            .apply_sample(parsed, true)
            .expect("wake keeps last valid snapshot");
        assert!(wake_ev.wake);
        assert_eq!(wake_ev.snapshot, wifi);
        assert_eq!(
            diff_snapshots(Some(&wifi), &wake_ev.snapshot, wake_ev.wake),
            NetworkChangeKind::WakeVerify
        );
    }

    #[test]
    fn macos_scutil_missing_ipv6_key_is_valid_ipv4_snapshot() {
        let parsed = parse_macos_scutil_results(
            Ok(ScutilKeyOutput {
                status_code: Some(0),
                stdout: "<dictionary> {\n  PrimaryInterface : en0\n  Router : 192.168.1.1\n}\n"
                    .to_string(),
            }),
            Ok(ScutilKeyOutput {
                status_code: Some(0),
                stdout: "  No such key\n".to_string(),
            }),
            Ok(ScutilKeyOutput {
                status_code: Some(0),
                stdout: "  No such key\n".to_string(),
            }),
            Some(
                "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255\n",
            ),
        )
        .expect("missing IPv6 key must not fail IPv4 snapshot");

        assert!(parsed.path_available);
        assert_eq!(parsed.interface.as_deref(), Some("en0"));
        assert_eq!(parsed.gateways, vec![ip4(192, 168, 1, 1)]);
        assert_eq!(parsed.local_ips, vec![ip4(192, 168, 1, 20)]);
        assert!(parsed.dns_servers.is_empty());
    }

    #[test]
    fn short_wake_with_unchanged_ip_triggers_single_wake_verify_without_restart() {
        let wifi = NetworkSnapshot {
            interface: Some("en0".to_string()),
            gateways: vec![ip4(192, 168, 1, 1)],
            local_ips: vec![ip4(192, 168, 1, 20)],
            dns_servers: vec![ip4(1, 1, 1, 1)],
            path_available: true,
        };
        let mut tracker = SnapshotTracker::new(Some(wifi.clone()));
        let mut deb = NetworkEventDebouncer::new(Duration::from_millis(1500));

        let ev1 = tracker
            .apply_sample(Ok(wifi.clone()), true)
            .expect("wake event emitted");
        deb.push(1000, ev1);

        assert!(tracker.apply_sample(Ok(wifi.clone()), false).is_none());

        let ev2 = tracker
            .apply_sample(Ok(wifi.clone()), true)
            .expect("second wake signal emitted");
        deb.push(1400, ev2);

        assert!(deb.poll_ready(2899).is_none());
        let merged = deb.poll_ready(2900).expect("single merged wake event");
        assert!(merged.wake);
        assert_eq!(merged.snapshot, wifi);
        assert_eq!(
            diff_snapshots(Some(&wifi), &merged.snapshot, merged.wake),
            NetworkChangeKind::WakeVerify
        );
        assert!(deb.poll_ready(5000).is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_real_scutil_collector_runs_cleanly() {
        let res = collect_macos_network_snapshot_result();
        assert!(res.is_ok(), "real scutil collector failed: {res:?}");
    }

    #[test]
    fn windows_snapshot_filters_own_wintun_and_picks_lowest_metric_external_route() {
        let interfaces = vec![
            WinInterfaceSample {
                luid: 10,
                alias: "Tachyon".to_string(),
                description: "Wintun Userspace Tunnel".to_string(),
                if_type: 53,
                oper_up: true,
                metric_v4: 1,
                metric_v6: 1,
                local_ips: vec![ip4(172, 19, 0, 1)],
                dns_servers: vec![ip4(172, 19, 0, 2)],
            },
            WinInterfaceSample {
                luid: 20,
                alias: "Wi-Fi".to_string(),
                description: "Intel Wi-Fi 6".to_string(),
                if_type: 71,
                oper_up: true,
                metric_v4: 35,
                metric_v6: 35,
                local_ips: vec![ip4(192, 168, 1, 44)],
                dns_servers: vec![ip4(192, 168, 1, 1), ip4(1, 1, 1, 1)],
            },
            WinInterfaceSample {
                luid: 30,
                alias: "Ethernet".to_string(),
                description: "Realtek PCIe".to_string(),
                if_type: 6,
                oper_up: true,
                metric_v4: 15,
                metric_v6: 15,
                local_ips: vec![ip4(10, 0, 0, 12)],
                dns_servers: vec![ip4(10, 0, 0, 1)],
            },
        ];
        let routes = vec![
            WinDefaultRouteSample {
                interface_luid: 10,
                next_hop: ip4(172, 19, 0, 1),
                metric: 0,
            },
            WinDefaultRouteSample {
                interface_luid: 20,
                next_hop: ip4(192, 168, 1, 1),
                metric: 0,
            },
            WinDefaultRouteSample {
                interface_luid: 30,
                next_hop: ip4(10, 0, 0, 1),
                metric: 10,
            },
        ];
        let snap = build_windows_network_snapshot(&interfaces, &routes);
        assert!(snap.path_available);
        assert_eq!(snap.interface.as_deref(), Some("Ethernet"));
        assert_eq!(snap.local_ips, vec![ip4(10, 0, 0, 12)]);
        assert_eq!(snap.dns_servers, vec![ip4(10, 0, 0, 1)]);
        assert_eq!(snap.gateways, vec![ip4(10, 0, 0, 1), ip4(192, 168, 1, 1)]);
    }

    #[test]
    fn windows_snapshot_filters_site_local_fec0_dns_and_link_local_ips() {
        let fec0_dns: IpAddr = "fec0:0:0:ffff::1".parse().unwrap();
        let fe80_ip: IpAddr = "fe80::1234".parse().unwrap();
        let interfaces = vec![WinInterfaceSample {
            luid: 42,
            alias: "Ethernet".to_string(),
            description: "LAN".to_string(),
            if_type: 6,
            oper_up: true,
            metric_v4: 10,
            metric_v6: 10,
            local_ips: vec![ip4(169, 254, 1, 5), fe80_ip, ip4(192, 168, 50, 10)],
            dns_servers: vec![fec0_dns, fe80_ip, ip4(192, 168, 50, 1), ip4(8, 8, 8, 8)],
        }];
        let routes = vec![WinDefaultRouteSample {
            interface_luid: 42,
            next_hop: ip4(192, 168, 50, 1),
            metric: 0,
        }];
        let snap = build_windows_network_snapshot(&interfaces, &routes);
        assert!(snap.path_available);
        assert_eq!(snap.local_ips, vec![ip4(192, 168, 50, 10)]);
        assert_eq!(
            snap.dns_servers,
            vec![ip4(192, 168, 50, 1), ip4(8, 8, 8, 8)]
        );
    }

    #[test]
    fn windows_snapshot_reports_route_lost_when_only_wintun_present() {
        let interfaces = vec![WinInterfaceSample {
            luid: 10,
            alias: "tachyon-tun".to_string(),
            description: "Wintun".to_string(),
            if_type: 53,
            oper_up: true,
            metric_v4: 1,
            metric_v6: 1,
            local_ips: vec![ip4(172, 19, 0, 1)],
            dns_servers: vec![ip4(172, 19, 0, 2)],
        }];
        let routes = vec![WinDefaultRouteSample {
            interface_luid: 10,
            next_hop: ip4(172, 19, 0, 1),
            metric: 0,
        }];
        let snap = build_windows_network_snapshot(&interfaces, &routes);
        assert!(!snap.path_available);
        assert!(snap.interface.is_none());
        assert!(snap.gateways.is_empty());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_real_iphlpapi_collector_runs_cleanly() {
        let res = windows_netmon::collect_windows_network_snapshot_result();
        assert!(res.is_ok(), "real iphlpapi collector failed: {res:?}");
    }
}
