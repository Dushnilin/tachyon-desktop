// Standalone AppKit smoke test. Never connects to a real VPN.
#import "../src/tray_macos.m"
#include <assert.h>

void setup_app(void) {
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
}

void exercise_menu(void) {
    assert(tachyon_menu_present());
    assert(!metrics.hidden && !metrics.enabled);
    assert([metrics.title isEqual:@"↓ 2.5 МБ/с   ↑ 128 КБ/с   ·   RTT 48 мс"]);
    tachyon_menu_metrics(0, 0, true, 0);
    assert([metrics.title isEqual:@"↓ 0 Б/с   ↑ 0 Б/с   ·   RTT —"]);
    tachyon_menu_metrics(0, 0, false, 0);
    assert([metrics.title isEqual:@"↓ —   ↑ —   ·   RTT —"]);
    tachyon_menu_update(1, true);
    tachyon_menu_metrics(1024, 0, true, 32);
    assert([metrics.title isEqual:@"↓ 1.0 KB/s   ↑ 0 B/s   ·   RTT 32 ms"]);
    tachyon_menu_update(1, false);
    assert([item.button.toolTip isEqual:@"Tachyon · Подключено"]);
    assert(item.menu.numberOfItems == 7);
    assert([[item.menu itemAtIndex:4].title isEqual:@"Отключить VPN"]);
    assert([item.menu itemAtIndex:0].enabled == NO);
    [item.menu performActionForItemAtIndex:3];
    [item.menu performActionForItemAtIndex:4];
    assert(![item.menu itemAtIndex:4].enabled);
    [target selectCommand:[item.menu itemAtIndex:4]];
    pendingUntil = 0;
    tachyon_menu_update(2, false);
    assert(metrics.hidden && metrics.title.length == 0);
    assert(![item.menu itemAtIndex:4].enabled);
    tachyon_menu_update(4, false);
    assert([item.menu itemAtIndex:4].enabled);
    assert([[item.menu itemAtIndex:4].title isEqual:@"Отключить VPN"]);
    [item.menu performActionForItemAtIndex:6];
    tachyon_menu_update(3, true);
    assert([item.button.toolTip isEqual:@"Tachyon · Error"]);
    tachyon_menu_update(0, true);
    assert([[item.menu itemAtIndex:4].title isEqual:@"Connect VPN"]);
    [item.menu performActionForItemAtIndex:4];
}
