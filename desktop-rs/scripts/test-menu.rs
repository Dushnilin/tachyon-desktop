// Run on a logged-in Mac from desktop-rs:
// clang -fobjc-arc -c scripts/test-menu.m -o /tmp/menu.o
// rustc --edition 2024 scripts/test-menu.rs -C link-arg=/tmp/menu.o -l framework=AppKit -l objc -o /tmp/test-menu
use std::sync::{Arc, Mutex};
#[repr(u8)]
enum TrayVisualState {
    Connected = 1,
}

#[path = "../src/tray_macos.rs"]
mod macos;

unsafe extern "C" {
    fn setup_app();
    fn exercise_menu();
}

fn main() {
    let events = Arc::new(Mutex::new(Vec::new()));
    macos::init(events.clone());
    unsafe { setup_app() };
    assert!(!macos::is_supported());
    macos::register_main_window();
    macos::register_main_window();
    assert!(macos::is_supported());
    macos::update_visual_status(TrayVisualState::Connected, false);
    macos::record_rates(2621440, 131072);
    macos::record_rtt(48);
    macos::update_connection("connected", false, false, false, false);
    assert!(macos::hide_to_tray());
    unsafe { exercise_menu() };
    assert!(!macos::toggle_maximize_window());
    macos::show_from_tray();
    assert_eq!(
        *events.lock().unwrap(),
        [
            "tray:show",
            "tray:disconnect",
            "tray:exit",
            "tray:connect",
            "tray:show"
        ]
    );
    macos::shutdown();
    macos::shutdown();
    assert!(!macos::is_supported());
    assert!(!macos::hide_to_tray());
}
