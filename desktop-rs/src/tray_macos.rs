//! AppKit calls back on the GPUI main thread. Queue commands instead of
//! re-entering the UI while NSMenu is tracking a selection.
use super::{Arc, Mutex, TrayVisualState};
use std::cell::RefCell;
use std::time::SystemTime;

type Events = Arc<Mutex<Vec<String>>>;
thread_local! {
    static EVENTS: RefCell<Option<Events>> = const { RefCell::new(None) };
    static RATES: std::cell::Cell<Option<(SystemTime,u64,u64)>> = const { std::cell::Cell::new(None) };
    static RTT: std::cell::Cell<Option<(SystemTime,i64)>> = const { std::cell::Cell::new(None) };
}

unsafe extern "C" {
    fn tachyon_menu_install(callback: extern "C" fn(u8));
    fn tachyon_menu_present() -> bool;
    fn tachyon_menu_hide() -> bool;
    fn tachyon_menu_update(state: u8, english: bool);
    fn tachyon_menu_metrics(rx: u64, tx: u64, fresh: bool, rtt: i64);
    fn tachyon_menu_remove();
}

extern "C" fn dispatch(action: u8) {
    let event = match action {
        0 => "tray:show",
        1 => "tray:connect",
        3 => "tray:disconnect",
        2 => "tray:exit",
        _ => return,
    };
    EVENTS.with_borrow(|slot| {
        if let Some(queue) = slot
            && let Ok(mut events) = queue.lock()
        {
            events.push(event.to_owned());
        }
    });
}

pub fn init(events: Events) {
    // NSApplication does not exist until the GPUI run loop starts.
    EVENTS.replace(Some(events));
}

pub fn register_main_window() {
    unsafe { tachyon_menu_install(dispatch) }
}

pub fn is_supported() -> bool {
    unsafe { tachyon_menu_present() }
}

pub fn hide_to_tray() -> bool {
    unsafe { tachyon_menu_hide() }
}

pub fn show_from_tray() {
    dispatch(0);
}

pub fn toggle_maximize_window() -> bool {
    false
}

pub fn update_visual_status(state: TrayVisualState, english: bool) {
    unsafe { tachyon_menu_update(state as u8, english) }
}

pub fn record_rates(rx: u64, tx: u64) {
    RATES.set(Some((SystemTime::now(), rx, tx)));
}

pub fn record_rtt(ms: i64) {
    RTT.set(Some((SystemTime::now(), ms)));
}

pub fn update_connection(status: &str, busy: bool, warning: bool, error: bool, english: bool) {
    let state = match status {
        "connected" if warning || error => 4,
        "connected" => 1,
        _ if busy => 2,
        _ if error => 3,
        _ => 0,
    };
    unsafe { tachyon_menu_update(state, english) }
    if status != "connected" {
        RATES.set(None);
        RTT.set(None);
        return;
    }
    // Wall time includes Mac sleep. Allow two missed tunnel probes (6s each).
    let rates = RATES
        .get()
        .filter(|(at, _, _)| at.elapsed().is_ok_and(|d| d.as_secs() < 5));
    let rtt = RTT
        .get()
        .filter(|(at, _)| at.elapsed().is_ok_and(|d| d.as_secs() < 18));
    let (rx, tx) = rates.map(|(_, rx, tx)| (rx, tx)).unwrap_or_default();
    unsafe { tachyon_menu_metrics(rx, tx, rates.is_some(), rtt.map_or(0, |(_, ms)| ms)) }
}

pub fn shutdown() {
    unsafe { tachyon_menu_remove() }
    EVENTS.replace(None);
}
