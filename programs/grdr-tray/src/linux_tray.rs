// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::mpsc::{Receiver, sync_channel};
use std::time::Duration;

use grdr_strings::{BRAND_SHORT_NAME, Locale, MessageKey, sanitize_untrusted_text};
use grdr_ui_model::{DeviceSurfaceState, NotificationVm, TrayVm, say};
use grdr_wire::limits::embedded_limits;
use zbus::connection::Builder;
use zbus::fdo::DBusProxy;
use zbus::names::OwnedUniqueName;
use zbus::{Connection, Error, ObjectPath, OwnedVariant, block_on, fdo};

use crate::ipc::TrayError;
use crate::linux_menu::DbusMenu;
use crate::linux_notifications::{
    DESKTOP_ENTRY, escape_markup, notify_on_bus, send_notification, service_missing,
};
use crate::shell::TrayMenuEntry;

const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const WATCHER_PATH: &str = "/StatusNotifierWatcher";
const ITEM_PATH: &str = "/StatusNotifierItem";
const MENU_PATH: &str = "/MenuBar";
const GLYPH_SIZE: i32 = 12;
const ICON_SIZE: i32 = 16;

type IconPixmaps = Vec<(i32, i32, Vec<u8>)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Surface {
    NoSession,
    Notifications,
    StatusIcon,
}

#[derive(PartialEq, Eq)]
enum FirstNotice {
    Pending,
    Delivered,
}

pub(crate) struct TrayHost {
    session: Option<Session>,
    surface: Surface,
    first_notice: FirstNotice,
    timeout: Duration,
}

struct Session {
    bus: Connection,
    watcher: Option<OwnedUniqueName>,
    clicks: Receiver<TrayMenuEntry>,
}

struct StatusItem {
    state: DeviceSurfaceState,
    pending: bool,
    tooltip: String,
}

impl TrayHost {
    pub(crate) fn start(_tooltip: &str) -> Result<Self, TrayError> {
        let limits = embedded_limits()
            .map_err(|_| TrayError::Desktop("could not read desktop integration limits"))?;
        Ok(Self {
            session: None,
            surface: Surface::NoSession,
            first_notice: FirstNotice::Pending,
            timeout: Duration::from_secs(limits.tray_poll_min_s),
        })
    }

    pub(crate) fn update(
        &mut self,
        tray: &TrayVm,
        tooltip: &str,
        menu: &[TrayMenuEntry],
        locale: Locale,
    ) -> Result<(), TrayError> {
        if self.session.is_none() {
            self.session = block_on(Session::connect(
                Builder::session(),
                tray.surface_state,
                self.timeout,
            ))?;
        }
        let Some(session) = self.session.as_mut() else {
            self.surface = Surface::NoSession;
            return Ok(());
        };
        let ready = match block_on(session.update(tray, tooltip, menu, locale)) {
            Ok(ready) => ready,
            Err(Error::InputOutput(_)) => {
                self.session = None;
                self.surface = Surface::NoSession;
                return Ok(());
            }
            Err(_) => return Err(TrayError::Desktop("could not update the Linux status icon")),
        };
        if ready {
            self.surface = Surface::StatusIcon;
            return Ok(());
        }
        let fallback = say(locale, MessageKey::TrayLinuxNoHost, &[]);
        if self.surface != Surface::Notifications {
            println!("{fallback}");
        }
        self.surface = Surface::Notifications;
        if self.first_notice == FirstNotice::Pending
            && block_on(send_notification(
                &session.bus,
                BRAND_SHORT_NAME,
                &escape_markup(&fallback),
            ))?
        {
            self.first_notice = FirstNotice::Delivered;
        }
        Ok(())
    }

    pub(crate) fn status(&self) -> &'static str {
        match self.surface {
            Surface::StatusIcon => "status-icon",
            Surface::Notifications => "notifications-only",
            Surface::NoSession => "no-desktop-session",
        }
    }

    pub(crate) fn notify(&self, notice: &NotificationVm) -> Result<(), TrayError> {
        if let Some(session) = &self.session {
            block_on(notify_on_bus(&session.bus, notice))?;
        }
        Ok(())
    }

    pub(crate) fn next_click(&self, wait: Duration) -> Option<TrayMenuEntry> {
        match &self.session {
            Some(session) => session.clicks.recv_timeout(wait).ok(),
            None => {
                std::thread::sleep(wait);
                None
            }
        }
    }
}

impl Session {
    async fn connect(
        builder: Builder<'_>,
        state: DeviceSurfaceState,
        timeout: Duration,
    ) -> Result<Option<Self>, TrayError> {
        let (sender, clicks) = sync_channel(1);
        let result = builder
            .method_timeout(timeout)
            .serve_at(MENU_PATH, DbusMenu::new(sender))
            .serve_at(
                ITEM_PATH,
                StatusItem {
                    state,
                    pending: false,
                    tooltip: String::new(),
                },
            )
            .build()
            .await;
        match result {
            Ok(bus) => Ok(Some(Self {
                bus,
                watcher: None,
                clicks,
            })),
            Err(
                Error::InputOutput(_)
                | Error::Address(_)
                | Error::Connection(..)
                | Error::Unsupported,
            ) => Ok(None),
            Err(_) => Err(TrayError::Desktop(
                "could not start the Linux desktop session connection",
            )),
        }
    }

    async fn update(
        &mut self,
        tray: &TrayVm,
        tooltip: &str,
        menu: &[TrayMenuEntry],
        locale: Locale,
    ) -> zbus::Result<bool> {
        let server = self.bus.object_server();
        let dbus_menu = server.interface::<_, DbusMenu>(MENU_PATH).await?;
        let revision = dbus_menu.get_mut().await.replace(menu, locale);
        let status = server.interface::<_, StatusItem>(ITEM_PATH).await?;
        let tooltip = sanitize_untrusted_text(tooltip);
        let pending = tray.pending_count > 0;
        let (icon_changed, tooltip_changed) = {
            let mut item = status.get_mut().await;
            let icon_changed = item.state != tray.surface_state || item.pending != pending;
            let tooltip_changed = item.tooltip != tooltip;
            item.state = tray.surface_state;
            item.pending = pending;
            item.tooltip = tooltip;
            (icon_changed, tooltip_changed)
        };
        let watcher = match find_host(&self.bus).await {
            Ok(watcher) => watcher,
            Err(error) if service_missing(&error) => None,
            Err(error) => return Err(error),
        };
        let Some(watcher) = watcher else {
            self.watcher = None;
            return Ok(false);
        };
        if self.watcher.as_ref() != Some(&watcher) {
            match self
                .bus
                .call_method(
                    Some(watcher.as_str()),
                    WATCHER_PATH,
                    Some(WATCHER),
                    "RegisterStatusNotifierItem",
                    &(ITEM_PATH,),
                )
                .await
            {
                Ok(_) => self.watcher = Some(watcher),
                Err(error) if service_missing(&error) => {
                    self.watcher = None;
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
        } else {
            if let Some(revision) = revision {
                DbusMenu::layout_updated(dbus_menu.signal_emitter(), revision, 0).await?;
            }
            if icon_changed {
                StatusItem::new_icon(status.signal_emitter()).await?;
            }
            if tooltip_changed {
                StatusItem::new_tool_tip(status.signal_emitter()).await?;
            }
        }
        Ok(true)
    }
}

async fn find_host(bus: &Connection) -> zbus::Result<Option<OwnedUniqueName>> {
    let owner = match DBusProxy::new(bus)
        .await?
        .get_name_owner(WATCHER.try_into()?)
        .await
    {
        Ok(owner) => owner,
        Err(fdo::Error::NameHasNoOwner(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let reply = bus
        .call_method(
            Some(owner.as_str()),
            WATCHER_PATH,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(WATCHER, "IsStatusNotifierHostRegistered"),
        )
        .await?;
    let registered = bool::try_from(reply.body().deserialize::<OwnedVariant>()?)?;
    Ok(registered.then_some(owner))
}

#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl StatusItem {
    #[zbus(property)]
    fn id(&self) -> &str {
        DESKTOP_ENTRY
    }

    #[zbus(property)]
    fn title(&self) -> &str {
        BRAND_SHORT_NAME
    }

    #[zbus(property)]
    fn category(&self) -> &str {
        "SystemServices"
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "Active"
    }

    #[zbus(property)]
    fn icon_name(&self) -> &str {
        if self.pending {
            ""
        } else {
            glyph(self.state).0
        }
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> IconPixmaps {
        vec![(
            ICON_SIZE,
            ICON_SIZE,
            icon_pixels(glyph(self.state).1, self.pending),
        )]
    }

    #[zbus(property, name = "ToolTip")]
    fn tool_tip(&self) -> (&str, IconPixmaps, &str, String) {
        (
            self.icon_name(),
            Vec::new(),
            BRAND_SHORT_NAME,
            escape_markup(&self.tooltip),
        )
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn menu(&self) -> fdo::Result<ObjectPath<'static>> {
        ObjectPath::try_from(MENU_PATH)
            .map_err(|_| fdo::Error::Failed("invalid menu object path".to_owned()))
    }

    #[zbus(signal)]
    async fn new_icon(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal, name = "NewToolTip")]
    async fn new_tool_tip(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;
}

fn glyph(state: DeviceSurfaceState) -> (&'static str, [u16; GLYPH_SIZE as usize]) {
    match state {
        DeviceSurfaceState::Protected => (
            "security-high",
            [
                0x060, 0x198, 0x606, 0x402, 0x412, 0x426, 0x454, 0x228, 0x210, 0x108, 0x090, 0x060,
            ],
        ),
        DeviceSurfaceState::RequestsOnly => (
            "view-visible",
            [
                0, 0, 0x0f0, 0x30c, 0x606, 0x963, 0x963, 0x606, 0x30c, 0x0f0, 0, 0,
            ],
        ),
        DeviceSurfaceState::ScanOnly => (
            "system-search",
            [
                0x1e0, 0x210, 0x408, 0x408, 0x408, 0x408, 0x210, 0x1e0, 0x030, 0x018, 0x00c, 0x006,
            ],
        ),
        DeviceSurfaceState::Degraded => (
            "dialog-warning",
            [
                0x060, 0x060, 0x090, 0x090, 0x168, 0x168, 0x264, 0x204, 0x462, 0x402, 0x801, 0xfff,
            ],
        ),
        DeviceSurfaceState::SafeMode => (
            "changes-prevent",
            [
                0x0f0, 0x108, 0x108, 0x108, 0x3fc, 0x204, 0x264, 0x264, 0x204, 0x204, 0x204, 0x3fc,
            ],
        ),
        DeviceSurfaceState::Stale => (
            "appointment-soon",
            [
                0x0f0, 0x30c, 0x402, 0x841, 0x841, 0x841, 0x871, 0x801, 0x801, 0x402, 0x30c, 0x0f0,
            ],
        ),
        DeviceSurfaceState::Snoozed => (
            "media-playback-pause",
            [
                0x0f0, 0x30c, 0x402, 0x801, 0x999, 0x999, 0x999, 0x999, 0x801, 0x402, 0x30c, 0x0f0,
            ],
        ),
    }
}

fn icon_pixels(rows: [u16; GLYPH_SIZE as usize], pending: bool) -> Vec<u8> {
    const TOP: i32 = 3;
    const LEFT: i32 = 1;
    let occupied = |x: i32, y: i32| {
        let x = x.saturating_sub(LEFT);
        let y = y.saturating_sub(TOP);
        let mask = u32::try_from(x)
            .ok()
            .filter(|_| x < GLYPH_SIZE)
            .and_then(|x| 0x800_u16.checked_shr(x));
        usize::try_from(y)
            .ok()
            .and_then(|y| rows.get(y))
            .zip(mask)
            .is_some_and(|(row, mask)| row & mask != 0)
    };
    (0..ICON_SIZE)
        .flat_map(|y| {
            (0..ICON_SIZE).flat_map(move |x| {
                let distance = x
                    .abs_diff(13)
                    .saturating_pow(2)
                    .saturating_add(y.abs_diff(3).saturating_pow(2));
                if pending && distance <= 9 {
                    if distance <= 4 {
                        [255, 245, 195, 75]
                    } else {
                        [255, 38, 39, 42]
                    }
                } else if occupied(x, y) {
                    [255, 250, 249, 246]
                } else if occupied(x.saturating_sub(1), y)
                    || occupied(x.saturating_add(1), y)
                    || occupied(x, y.saturating_sub(1))
                    || occupied(x, y.saturating_add(1))
                {
                    [255, 38, 39, 42]
                } else {
                    [0; 4]
                }
            })
        })
        .collect()
}

#[cfg(test)]
#[path = "linux_tray_tests.rs"]
mod tests;
