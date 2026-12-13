// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::cell::RefCell;
use std::time::{Duration, Instant};

use grdr_strings::Locale;
use grdr_ui_model::{DeviceSurfaceState, TrayVm};
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::NSObject;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, sel};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSCellImagePosition, NSEventMask, NSImage,
    NSMenu, NSMenuItem, NSStatusBar, NSStatusItem, NSUserInterfaceLayoutDirection,
    NSVariableStatusItemLength,
};
use objc2_foundation::{NSDate, NSDefaultRunLoopMode, NSString};

use crate::ipc::TrayError;
use crate::shell::{TrayMenuEntry, menu_divider_after};

#[derive(Default)]
struct MenuSelection {
    ids: RefCell<Vec<String>>,
    clicked: RefCell<Option<String>>,
}

pub(crate) struct TrayHost {
    main_thread: MainThreadMarker,
    app: Retained<NSApplication>,
    bar: Retained<NSStatusBar>,
    item: Retained<NSStatusItem>,
    target: Retained<MenuTarget>,
}

define_class!(
    #[name = "GrdrTrayMenuTarget"]
    // SAFETY: NSObject is the target's base class and AppKit calls it on the main thread.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = MenuSelection]
    struct MenuTarget;

    impl MenuTarget {
        // SAFETY: The action is installed only on NSMenuItems, which supply themselves.
        #[unsafe(method(grdrSelectMenuItem:))]
        fn select(&self, sender: &NSMenuItem) {
            if let Ok(index) = usize::try_from(sender.tag()) {
                *self.ivars().clicked.borrow_mut() = self.ivars().ids.borrow().get(index).cloned();
            }
        }
    }
);

impl MenuTarget {
    #[allow(unsafe_code)]
    fn new(main_thread: MainThreadMarker) -> Retained<Self> {
        let target = Self::alloc(main_thread).set_ivars(MenuSelection::default());
        // SAFETY: NSObject is the declared superclass and init preserves the allocated target.
        unsafe { objc2::msg_send![super(target), init] }
    }
}

impl TrayHost {
    pub(crate) fn start(_tooltip: &str) -> Result<Self, TrayError> {
        let main_thread =
            MainThreadMarker::new().ok_or(TrayError::Desktop("AppKit requires the main thread"))?;
        autoreleasepool(|_| {
            let app = NSApplication::sharedApplication(main_thread);
            if !app.setActivationPolicy(NSApplicationActivationPolicy::Accessory) {
                return Err(TrayError::Desktop("could not start the menu bar app"));
            }
            app.finishLaunching();
            let bar = NSStatusBar::systemStatusBar();
            let item = bar.statusItemWithLength(NSVariableStatusItemLength);
            Ok(Self {
                main_thread,
                app,
                bar,
                item,
                target: MenuTarget::new(main_thread),
            })
        })
    }

    pub(crate) fn update(
        &mut self,
        tray: &TrayVm,
        tooltip: &str,
        entries: &[TrayMenuEntry],
        locale: Locale,
    ) -> Result<(), TrayError> {
        autoreleasepool(|_| {
            let button = self
                .item
                .button(self.main_thread)
                .ok_or(TrayError::Desktop("AppKit did not provide a status button"))?;
            let tooltip = NSString::from_str(tooltip);
            let name = NSString::from_str(symbol_name(tray.surface_state));
            let image =
                NSImage::imageWithSystemSymbolName_accessibilityDescription(&name, Some(&tooltip))
                    .ok_or(TrayError::Desktop(
                        "AppKit did not provide the status glyph",
                    ))?;
            image.setTemplate(true);
            button.setImage(Some(&image));
            button.setImagePosition(NSCellImagePosition::ImageLeft);
            button.setTitle(&NSString::from_str(if tray.pending_count == 0 {
                ""
            } else {
                "•"
            }));
            button.setToolTip(Some(&tooltip));

            let menu = NSMenu::new(self.main_thread);
            menu.setAutoenablesItems(false);
            menu.setUserInterfaceLayoutDirection(if locale.direction() == "rtl" {
                NSUserInterfaceLayoutDirection::RightToLeft
            } else {
                NSUserInterfaceLayoutDirection::LeftToRight
            });
            for (index, entry) in entries.iter().enumerate() {
                let item = NSMenuItem::new(self.main_thread);
                item.setTitle(&NSString::from_str(&entry.label));
                item.setEnabled(entry.enabled);
                if entry.enabled {
                    let tag = isize::try_from(index)
                        .map_err(|_| TrayError::Desktop("menu contains too many items"))?;
                    bind_menu_item(&item, &self.target, tag);
                }
                menu.addItem(&item);
                if menu_divider_after(index, entry) {
                    menu.addItem(&NSMenuItem::separatorItem(self.main_thread));
                }
            }
            *self.target.ivars().ids.borrow_mut() =
                entries.iter().map(|entry| entry.id.clone()).collect();
            self.item.setMenu(Some(&menu));
            Ok(())
        })
    }

    pub(crate) fn next_click(&self, wait: Duration) -> Option<String> {
        let started = Instant::now();
        loop {
            if let Some(id) = self.target.ivars().clicked.borrow_mut().take() {
                return Some(id);
            }
            let remaining = wait.saturating_sub(started.elapsed());
            if remaining.is_zero() || !self.dispatch_event(remaining) {
                return self.target.ivars().clicked.borrow_mut().take();
            }
        }
    }

    #[allow(unsafe_code)]
    fn dispatch_event(&self, wait: Duration) -> bool {
        autoreleasepool(|_| {
            let deadline = NSDate::dateWithTimeIntervalSinceNow(wait.as_secs_f64());
            // SAFETY: Foundation provides this immutable run loop mode for the process lifetime.
            let mode = unsafe { NSDefaultRunLoopMode };
            let Some(event) = self.app.nextEventMatchingMask_untilDate_inMode_dequeue(
                NSEventMask::Any,
                Some(&deadline),
                mode,
                true,
            ) else {
                return false;
            };
            self.app.sendEvent(&event);
            true
        })
    }
}

impl Drop for TrayHost {
    fn drop(&mut self) {
        self.item.setMenu(None);
        self.bar.removeStatusItem(&self.item);
    }
}

#[allow(unsafe_code)]
fn bind_menu_item(item: &NSMenuItem, target: &MenuTarget, tag: isize) {
    item.setTag(tag);
    // SAFETY: MenuTarget owns this selector with NSMenuItem as its sender.
    // TrayHost retains the target until after detaching the menu.
    unsafe {
        item.setTarget(Some(target));
        item.setAction(Some(sel!(grdrSelectMenuItem:)));
    }
}

fn symbol_name(state: DeviceSurfaceState) -> &'static str {
    match state {
        DeviceSurfaceState::Protected => "checkmark.shield",
        DeviceSurfaceState::RequestsOnly => "eye",
        DeviceSurfaceState::ScanOnly => "magnifyingglass",
        DeviceSurfaceState::Degraded => "exclamationmark.triangle",
        DeviceSurfaceState::SafeMode => "lock.shield",
        DeviceSurfaceState::Stale => "clock",
        DeviceSurfaceState::Snoozed => "pause.circle",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_every_surface_state_to_sf_symbol() {
        for state in [
            DeviceSurfaceState::Protected,
            DeviceSurfaceState::RequestsOnly,
            DeviceSurfaceState::ScanOnly,
            DeviceSurfaceState::Degraded,
            DeviceSurfaceState::SafeMode,
            DeviceSurfaceState::Stale,
            DeviceSurfaceState::Snoozed,
        ] {
            assert!(!symbol_name(state).is_empty());
        }
    }
}
