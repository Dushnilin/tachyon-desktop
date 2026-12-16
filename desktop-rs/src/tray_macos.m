#import <AppKit/AppKit.h>
#include <stdbool.h>

typedef void (*MenuCallback)(uint8_t);
@interface TachyonMenuTarget : NSObject
@property(nonatomic) MenuCallback callback;
@end

@implementation TachyonMenuTarget
- (void)selectCommand:(NSMenuItem *)sender {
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

bool tachyon_menu_present(void) {
    return NSThread.isMainThread && item != nil && item.visible;
}

void tachyon_menu_update(uint8_t state, bool english) {
    if (!NSThread.isMainThread || !item || state > 3 ||
        (lastState == state && lastEnglish == english)) return;
    lastState = state;
    lastEnglish = english;
    NSArray *labels = english
        ? @[@"Disconnected", @"Connected", @"Connecting / warning", @"Error"]
        : @[@"Отключено", @"Подключено", @"Подключение / предупреждение", @"Ошибка"];
    NSString *title = [@"Tachyon · " stringByAppendingString:labels[state]];
    NSImage *image = nil;
    if (@available(macOS 11.0, *)) {
        NSString *symbol = @[@"bolt.slash", @"bolt.fill", @"bolt.circle",
                             @"exclamationmark.triangle"][state];
        image = [NSImage imageWithSystemSymbolName:symbol accessibilityDescription:title];
    }
    item.button.image = image;
    item.button.title = image ? @"" : @"⚡";
    item.button.toolTip = title;
    [item.menu itemAtIndex:0].title = title;
    [item.menu itemAtIndex:2].title = english ? @"Open Tachyon" : @"Открыть Tachyon";
    NSString *command = english ? @"Toggle VPN" : @"Включить / выключить VPN";
    if (state == 0) command = english ? @"Connect VPN" : @"Подключить VPN";
    if (state == 1) command = english ? @"Disconnect VPN" : @"Отключить VPN";
    [item.menu itemAtIndex:3].title = command;
    [item.menu itemAtIndex:5].title = english ? @"Quit Tachyon" : @"Выйти из Tachyon";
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
    target = nil;
    lastState = -1;
}
