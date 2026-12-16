// Standalone AppKit smoke test. Never connects to a real VPN.
#import "../src/tray_macos.m"
#include <assert.h>

void setup_app(void) {
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
}

void exercise_menu(void) {
    assert(tachyon_menu_present());
    assert([item.button.toolTip isEqual:@"Tachyon · Подключено"]);
    assert(item.menu.numberOfItems == 6);
    assert([[item.menu itemAtIndex:3].title isEqual:@"Отключить VPN"]);
    assert([item.menu itemAtIndex:0].enabled == NO);
    [item.menu performActionForItemAtIndex:2];
    [item.menu performActionForItemAtIndex:3];
    assert(![item.menu itemAtIndex:3].enabled);
    [target selectCommand:[item.menu itemAtIndex:3]];
    pendingUntil = 0;
    tachyon_menu_update(2, false);
    assert(![item.menu itemAtIndex:3].enabled);
    tachyon_menu_update(4, false);
    assert([item.menu itemAtIndex:3].enabled);
    assert([[item.menu itemAtIndex:3].title isEqual:@"Отключить VPN"]);
    [item.menu performActionForItemAtIndex:5];
    tachyon_menu_update(3, true);
    assert([item.button.toolTip isEqual:@"Tachyon · Error"]);
    tachyon_menu_update(0, true);
    assert([[item.menu itemAtIndex:3].title isEqual:@"Connect VPN"]);
    [item.menu performActionForItemAtIndex:3];
}
