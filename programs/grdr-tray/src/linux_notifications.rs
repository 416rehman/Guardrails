// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashMap;
use std::time::Duration;

use futures_util::StreamExt;
use grdr_strings::{BRAND_SHORT_NAME, sanitize_untrusted_text};
use grdr_ui_model::NotificationVm;
use grdr_wire::limits::embedded_limits;
use zbus::connection::Builder;
use zbus::fdo::DBusProxy;
use zbus::{Connection, Error, Proxy, Variant, block_on, fdo};

use crate::ipc::TrayError;
use crate::shell::{TrayAction, TrayMenuEntry};

pub(crate) const NOTIFICATIONS: &str = "org.freedesktop.Notifications";
pub(crate) const NOTIFICATIONS_PATH: &str = "/org/freedesktop/Notifications";
pub(crate) const DESKTOP_ENTRY: &str = "grdr";

pub(crate) fn notify_once(notice: &NotificationVm) -> Result<(), TrayError> {
    block_on(async {
        if let Some(bus) = connect().await? {
            notify_on_bus(&bus, notice).await?;
        }
        Ok(())
    })
}

pub(crate) async fn notify_on_bus(
    bus: &Connection,
    notice: &NotificationVm,
) -> Result<(), TrayError> {
    let title = format!("{BRAND_SHORT_NAME} ({})", notice.count);
    let body = escape_markup(&sanitize_untrusted_text(&notice.title));
    send_notification(bus, &title, &body).await.map(|_| ())
}

pub(crate) async fn send_notification(
    bus: &Connection,
    title: &str,
    body: &str,
) -> Result<bool, TrayError> {
    match Proxy::new(bus, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS).await {
        Ok(proxy) => match notify(&proxy, title, body, &[], -1).await {
            Ok(_) => Ok(true),
            Err(error) if service_missing(&error) => Ok(false),
            Err(_) => Err(TrayError::Desktop(
                "could not deliver a Linux desktop notification",
            )),
        },
        Err(error) if service_missing(&error) => Ok(false),
        Err(_) => Err(TrayError::Desktop(
            "could not reach Linux desktop notifications",
        )),
    }
}

pub(crate) fn show_status(
    summary: &str,
    menu: &[TrayMenuEntry],
) -> Result<Option<TrayAction>, TrayError> {
    block_on(async {
        let Some(bus) = connect().await? else {
            return Ok(None);
        };
        match show_status_on_bus(&bus, summary, menu).await {
            Ok(action) => Ok(action),
            Err(error) if service_missing(&error) => Ok(None),
            Err(_) => Err(TrayError::Desktop(
                "could not show device status on the desktop",
            )),
        }
    })
}

pub(crate) async fn show_status_on_bus(
    bus: &Connection,
    summary: &str,
    menu: &[TrayMenuEntry],
) -> zbus::Result<Option<TrayAction>> {
    let owner = DBusProxy::new(bus)
        .await?
        .get_name_owner(NOTIFICATIONS.try_into()?)
        .await?;
    let proxy = Proxy::new(bus, owner.as_str(), NOTIFICATIONS_PATH, NOTIFICATIONS).await?;
    let action_signals = proxy
        .receive_signal("ActionInvoked")
        .await?
        .map(|message| (true, message));
    let closed_signals = proxy
        .receive_signal("NotificationClosed")
        .await?
        .map(|message| (false, message));
    let mut signals =
        futures_util::stream::select(Box::pin(action_signals), Box::pin(closed_signals));
    let review_entries: Vec<_> = menu
        .iter()
        .filter(|entry| {
            entry.enabled && matches!(entry.action, TrayAction::OpenApprovalPrompt { .. })
        })
        .collect();
    let action_ids: Vec<_> = (0..review_entries.len())
        .map(|index| index.to_string())
        .collect();
    let actions: Vec<_> = action_ids
        .iter()
        .zip(&review_entries)
        .flat_map(|(id, entry)| [id.as_str(), entry.label.as_str()])
        .collect();
    let limits =
        embedded_limits().map_err(|_| Error::Failure("embedded limits unavailable".to_owned()))?;
    let wait = Duration::from_secs(limits.tray_poll_max_s);
    let expires = i32::try_from(wait.as_millis()).unwrap_or(i32::MAX);
    let summary = escape_markup(&sanitize_untrusted_text(summary));
    let id = notify(&proxy, BRAND_SHORT_NAME, &summary, &actions, expires).await?;
    if actions.is_empty() {
        return Ok(None);
    }
    let result = zruntime::SharedRuntime::current()?
        .timeout(wait, async {
            while let Some((is_action, message)) = signals.next().await {
                let body = message.body();
                if is_action {
                    let Ok((notice_id, action)) = body.deserialize::<(u32, &str)>() else {
                        continue;
                    };
                    if notice_id == id
                        && let Ok(index) = action.parse::<usize>()
                        && let Some(entry) = review_entries.get(index)
                    {
                        return Some(entry.action.clone());
                    }
                } else if let Ok((notice_id, _reason)) = body.deserialize::<(u32, u32)>()
                    && notice_id == id
                {
                    return None;
                }
            }
            None
        })
        .await;
    Ok(result.ok().flatten())
}

async fn connect() -> Result<Option<Connection>, TrayError> {
    let timeout = embedded_limits()
        .map_err(|_| TrayError::Desktop("could not read desktop integration limits"))?
        .tray_poll_min_s;
    match Builder::session()
        .method_timeout(Duration::from_secs(timeout))
        .build()
        .await
    {
        Ok(bus) => Ok(Some(bus)),
        Err(
            Error::InputOutput(_) | Error::Address(_) | Error::Connection(..) | Error::Unsupported,
        ) => Ok(None),
        Err(_) => Err(TrayError::Desktop(
            "could not connect to Linux desktop notifications",
        )),
    }
}

async fn notify(
    proxy: &Proxy<'_>,
    title: &str,
    body: &str,
    actions: &[&str],
    expiry: i32,
) -> zbus::Result<u32> {
    let hints = HashMap::from([("desktop-entry", Variant::from(DESKTOP_ENTRY))]);
    proxy
        .call(
            "Notify",
            &(
                BRAND_SHORT_NAME,
                0_u32,
                "",
                title,
                body,
                actions,
                hints,
                expiry,
            ),
        )
        .await
}

pub(crate) fn service_missing(error: &Error) -> bool {
    matches!(error, Error::FDO(error) if matches!(error.as_ref(),
        fdo::Error::ServiceUnknown(_) | fdo::Error::NameHasNoOwner(_)))
}

pub(crate) fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
