#import <AppKit/AppKit.h>
#include <stdbool.h>

typedef void (*MenuCallback)(uint8_t);
static NSTimeInterval pendingUntil;
@interface TachyonMenuTarget : NSObject
@property(nonatomic) BOOL connected;
@property(nonatomic) MenuCallback callback;
@end

@implementation TachyonMenuTarget
- (void)selectCommand:(NSMenuItem *)sender {
    if (sender.tag == 1) {
        if (!sender.enabled) return;
        pendingUntil = NSProcessInfo.processInfo.systemUptime + 2;
        sender.enabled = NO;
        self.callback(self.connected ? 3 : 1);
        return;
    }
    if (sender.tag == 0) {
        [NSApp unhide:nil];
        for (NSWindow *window in NSApp.windows) {
            if (window.isMiniaturized && window.canBecomeMainWindow)
                [window deminiaturize:nil];
        }
    }
    self.callback((uint8_t)sender.tag);
}
@end

// NSMenuItem.target is weak. Keep both objects for the lifetime of the app.
static TachyonMenuTarget *target;
static NSStatusItem *item;
static int lastState = -1;
static bool lastEnglish;
static NSMenuItem *metrics;
static bool metricsValid;

static NSString *rate(uint64_t bytes) {
    NSArray *units = lastEnglish ? @[@"B/s", @"KB/s", @"MB/s", @"GB/s"]
                                 : @[@"Б/с", @"КБ/с", @"МБ/с", @"ГБ/с"];
    double value = bytes;
    NSUInteger i = 0;
    while (value >= 1024 && i < 3) {
        value /= 1024;
        i++;
    }
    return [NSString stringWithFormat:@"%.*f %@", i && value < 10 ? 1 : 0, value, units[i]];
}

void tachyon_menu_metrics(uint64_t rx, uint64_t tx, bool fresh, int64_t rtt) {
    if (!NSThread.isMainThread || !metrics || metrics.hidden) return;
    static uint64_t prevRx, prevTx;
    static bool prevFresh;
    static int64_t prevRtt;
    if (metricsValid && rx == prevRx && tx == prevTx && fresh == prevFresh && rtt == prevRtt) return;
    prevRx = rx;
    prevTx = tx;
    prevFresh = fresh;
    prevRtt = rtt;
    metricsValid = true;
    NSString *delay = rtt > 0 ? [NSString stringWithFormat:@"%lld %@", rtt, lastEnglish ? @"ms" : @"мс"] : @"—";
    metrics.title = [NSString stringWithFormat:@"↓ %@   ↑ %@   ·   RTT %@",
                     fresh ? rate(rx) : @"—", fresh ? rate(tx) : @"—", delay];
}

bool tachyon_menu_present(void) {
    return NSThread.isMainThread && item != nil && item.visible;
}

void tachyon_menu_update(uint8_t state, bool english) {
    if (!NSThread.isMainThread || !item || state > 4) return;
    NSMenuItem *toggle = [item.menu itemAtIndex:4];
    toggle.enabled = state != 2 && NSProcessInfo.processInfo.systemUptime >= pendingUntil;
    if (lastState == state && lastEnglish == english) return;
    lastState = state;
    lastEnglish = english;
    NSArray *labels = english
        ? @[@"Disconnected", @"Connected", @"Connecting…", @"Error", @"Connection issue"]
        : @[@"Отключено", @"Подключено", @"Подключение…", @"Ошибка", @"Проблема со связью"];
    NSString *title = [@"Tachyon · " stringByAppendingString:labels[state]];
    NSImage *image = nil;
    if (@available(macOS 11.0, *)) {
        NSString *symbol = @[@"bolt.slash", @"bolt.fill", @"bolt.circle",
                             @"exclamationmark.triangle", @"exclamationmark.triangle"][state];
        image = [NSImage imageWithSystemSymbolName:symbol accessibilityDescription:title];
    }
    item.button.image = image;
    item.button.title = image ? @"" : @"⚡";
    item.button.toolTip = title;
    [item.menu itemAtIndex:0].title = title;
    [item.menu itemAtIndex:3].title = english ? @"Open Tachyon" : @"Открыть Tachyon";
    BOOL active = state == 1 || state == 4;
    metrics.hidden = !active;
    metricsValid = false;
    if (!active) metrics.title = @"";
    target.connected = active;
    toggle.title = active ? (english ? @"Disconnect VPN" : @"Отключить VPN")
                          : (english ? @"Connect VPN" : @"Подключить VPN");
    [item.menu itemAtIndex:6].title = english ? @"Quit Tachyon" : @"Выйти из Tachyon";
}

void tachyon_menu_install(MenuCallback callback) {
    if (!NSThread.isMainThread || !NSApp || item) return;
    item = [NSStatusBar.systemStatusBar statusItemWithLength:NSSquareStatusItemLength];
    if (!item) return;
    target = [TachyonMenuTarget new];
    target.callback = callback;
    NSMenu *menu = [NSMenu new];
    menu.autoenablesItems = NO;
    [menu addItemWithTitle:@"Tachyon" action:NULL keyEquivalent:@""].enabled = NO;
    metrics = [menu addItemWithTitle:@"" action:NULL keyEquivalent:@""];
    metrics.enabled = NO;
    for (NSInteger tag = 0; tag < 3; tag++) {
        if (tag != 1) [menu addItem:NSMenuItem.separatorItem];
        NSMenuItem *button = [menu addItemWithTitle:@"" action:@selector(selectCommand:) keyEquivalent:@""];
        button.target = target;
        button.tag = tag;
    }
    item.menu = menu;
    tachyon_menu_update(0, true);
}

bool tachyon_menu_hide(void) {
    if (!tachyon_menu_present()) return false;
    [NSApp hide:nil];
    return true;
}

void tachyon_menu_remove(void) {
    if (!NSThread.isMainThread || !item) return;
    [NSStatusBar.systemStatusBar removeStatusItem:item];
    item = nil;
    metrics = nil;
    target = nil;
    lastState = -1;
    pendingUntil = 0;
}
