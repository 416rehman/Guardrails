// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use grdr_ui_model::{AppVm, NotificationKind};
use zbus::Variant;

use super::*;
use crate::linux_notifications::{NOTIFICATIONS, NOTIFICATIONS_PATH, show_status_on_bus};
use crate::shell::{TrayAction, build_tray_menu};

#[derive(Clone, Copy)]
enum NoticeReply {
    InvokeAction,
    CloseNotice,
}

struct PrivateBus {
    address: String,
    child: Child,
}

struct NotificationServer {
    captured: Arc<Mutex<Vec<String>>>,
    reply: NoticeReply,
}

struct Watcher {
    has_host: Arc<AtomicBool>,
    registrations: Arc<Mutex<Vec<String>>>,
}

impl PrivateBus {
    fn start() -> Self {
        let child = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("dbus-daemon is installed");
        let mut bus = Self {
            child,
            address: String::new(),
        };
        let stdout = bus.child.stdout.take().unwrap();
        BufReader::new(stdout).read_line(&mut bus.address).unwrap();
        bus
    }

    fn builder(&self) -> Builder<'_> {
        Builder::address(self.address.trim()).method_timeout(Duration::from_secs(5))
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[zbus::interface(name = "org.freedesktop.Notifications")]
impl NotificationServer {
    #[allow(clippy::too_many_arguments)]
    async fn notify(
        &self,
        _app: &str,
        _replaces_id: u32,
        _icon: &str,
        _summary: &str,
        body: &str,
        actions: Vec<String>,
        hints: HashMap<String, OwnedVariant>,
        _expiry: i32,
        #[zbus(signal_emitter)] emitter: zbus::object_server::SignalEmitter<'_>,
    ) -> u32 {
        assert_eq!(
            hints
                .get("desktop-entry")
                .and_then(|value| <&str>::try_from(value).ok()),
            Some(DESKTOP_ENTRY)
        );
        let id = {
            let mut captured = self.captured.lock().unwrap();
            captured.push(body.to_owned());
            u32::try_from(captured.len()).unwrap()
        };
        if let Some(key) = actions.first() {
            assert_eq!(key, "0");
            match self.reply {
                NoticeReply::InvokeAction => {
                    Self::action_invoked(&emitter, id.saturating_add(1), key)
                        .await
                        .unwrap();
                    Self::action_invoked(&emitter, id, key).await.unwrap();
                }
                NoticeReply::CloseNotice => {
                    Self::notification_closed(&emitter, id.saturating_add(1), 2)
                        .await
                        .unwrap();
                    Self::notification_closed(&emitter, id, 2).await.unwrap();
                }
            }
        }
        id
    }

    #[zbus(signal)]
    async fn action_invoked(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        notice_id: u32,
        action_id: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn notification_closed(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        notice_id: u32,
        reason: u32,
    ) -> zbus::Result<()>;
}

#[zbus::interface(name = "org.kde.StatusNotifierWatcher")]
impl Watcher {
    #[zbus(property)]
    fn is_status_notifier_host_registered(&self) -> bool {
        self.has_host.load(Ordering::Relaxed)
    }

    fn register_status_notifier_item(&self, path: String) {
        self.registrations.lock().unwrap().push(path);
    }
}

#[test]
fn absent_host_keeps_approval_notifications_and_reports_the_fallback() {
    let bus = PrivateBus::start();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let _notifications = block_on(
        bus.builder()
            .name(NOTIFICATIONS)
            .serve_at(
                NOTIFICATIONS_PATH,
                NotificationServer {
                    captured: captured.clone(),
                    reply: NoticeReply::InvokeAction,
                },
            )
            .build(),
    )
    .unwrap();
    let tray = AppVm::demo().tray_vm();
    let mut host = TrayHost::start("").unwrap();
    host.session = block_on(Session::connect(
        bus.builder(),
        tray.surface_state,
        host.timeout,
    ))
    .unwrap();
    assert!(host.session.is_some());
    let limits = embedded_limits().unwrap();
    let menu = build_tray_menu(&tray, Locale::EnUs, false, &limits);
    host.update(&tray, &tray.status_line, &menu, Locale::EnUs)
        .unwrap();
    assert_eq!(host.status(), "notifications-only");
    host.update(&tray, &tray.status_line, &menu, Locale::EnUs)
        .unwrap();
    host.notify(&NotificationVm {
        title: "Request <review>".to_owned(),
        reference: "private-reference".to_owned(),
        deep_link: "grdr://approval/private-reference".to_owned(),
        count: 1,
        kind: NotificationKind::ApprovalWaiting,
        coalesce_key: "request".to_owned(),
    })
    .unwrap();
    let notices = captured.lock().unwrap();
    assert_eq!(notices.len(), 2);
    assert!(notices.first().unwrap().contains("app launcher"));
    assert_eq!(notices.last().unwrap(), "Request &lt;review&gt;");
}

#[test]
fn absent_session_bus_reports_no_desktop_session_without_failing() {
    let tray = AppVm::demo().tray_vm();
    let host = TrayHost::start("").unwrap();
    assert_eq!(host.status(), "no-desktop-session");
    let connected = block_on(Session::connect(
        Builder::address("").method_timeout(Duration::from_secs(1)),
        tray.surface_state,
        Duration::from_secs(1),
    ))
    .unwrap();
    assert!(connected.is_none());
}

#[test]
fn launcher_reviews_an_approval_without_a_status_host_or_desktop_app() {
    let bus = PrivateBus::start();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let _notifications = block_on(
        bus.builder()
            .name(NOTIFICATIONS)
            .serve_at(
                NOTIFICATIONS_PATH,
                NotificationServer {
                    captured: captured.clone(),
                    reply: NoticeReply::InvokeAction,
                },
            )
            .build(),
    )
    .unwrap();
    let client = block_on(bus.builder().build()).unwrap();
    let tray = AppVm::demo().tray_vm();
    let menu = build_tray_menu(&tray, Locale::EnUs, false, &embedded_limits().unwrap());
    let expected = menu
        .iter()
        .find(|entry| matches!(entry.action, TrayAction::OpenApprovalPrompt { .. }));
    let actual = block_on(show_status_on_bus(&client, &tray.status_line, &menu)).unwrap();
    assert_eq!(actual.as_ref(), expected.map(|entry| &entry.action));
    assert!(actual.is_some());
    assert_eq!(captured.lock().unwrap().len(), 1);
}

#[test]
fn closing_status_notification_stops_waiting_cleanly() {
    let bus = PrivateBus::start();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let _notifications = block_on(
        bus.builder()
            .name(NOTIFICATIONS)
            .serve_at(
                NOTIFICATIONS_PATH,
                NotificationServer {
                    captured: captured.clone(),
                    reply: NoticeReply::CloseNotice,
                },
            )
            .build(),
    )
    .unwrap();
    let client = block_on(bus.builder().build()).unwrap();
    let tray = AppVm::demo().tray_vm();
    let menu = build_tray_menu(&tray, Locale::EnUs, false, &embedded_limits().unwrap());
    let actual = block_on(show_status_on_bus(&client, &tray.status_line, &menu)).unwrap();
    assert!(actual.is_none());
    assert_eq!(captured.lock().unwrap().len(), 1);
}

#[test]
fn watcher_can_gain_a_host_and_send_only_current_enabled_menu_actions() {
    let bus = PrivateBus::start();
    let has_host = Arc::new(AtomicBool::new(false));
    let registrations = Arc::new(Mutex::new(Vec::new()));
    let watcher = block_on(
        bus.builder()
            .name(WATCHER)
            .serve_at(
                WATCHER_PATH,
                Watcher {
                    has_host: has_host.clone(),
                    registrations: registrations.clone(),
                },
            )
            .build(),
    )
    .unwrap();
    let tray = AppVm::demo().tray_vm();
    let limits = embedded_limits().unwrap();
    let menu = build_tray_menu(&tray, Locale::EnUs, false, &limits);
    let mut session = block_on(Session::connect(
        bus.builder(),
        tray.surface_state,
        Duration::from_secs(5),
    ))
    .unwrap()
    .unwrap();
    assert!(!block_on(session.update(&tray, &tray.status_line, &menu, Locale::EnUs)).unwrap());
    has_host.store(true, Ordering::Relaxed);
    assert!(block_on(session.update(&tray, &tray.status_line, &menu, Locale::EnUs)).unwrap());
    assert_eq!(*registrations.lock().unwrap(), [ITEM_PATH]);
    let client = block_on(bus.builder().build()).unwrap();
    let name = session.bus.unique_name().unwrap().as_str().to_owned();
    let response = block_on(client.call_method(
        Some(name.as_str()),
        MENU_PATH,
        Some("com.canonical.dbusmenu"),
        "GetLayout",
        &(0_i32, -1_i32, Vec::<String>::new()),
    ))
    .unwrap();
    type Layout = (i32, HashMap<String, OwnedVariant>, Vec<OwnedVariant>);
    let (_, (root, _, children)) = response.body().deserialize::<(u32, Layout)>().unwrap();
    assert_eq!(root, 0);
    assert!(children.len() > menu.len());
    let response = block_on(client.call_method(
        Some(name.as_str()),
        MENU_PATH,
        Some("com.canonical.dbusmenu"),
        "GetGroupProperties",
        &(Vec::<i32>::new(), Vec::<String>::new()),
    ))
    .unwrap();
    let properties = response
        .body()
        .deserialize::<Vec<(i32, HashMap<String, OwnedVariant>)>>()
        .unwrap();
    let status_id = properties
        .iter()
        .find(|(_, props)| {
            props
                .get("enabled")
                .and_then(|value| bool::try_from(value).ok())
                == Some(false)
        })
        .unwrap()
        .0;
    let approval = menu
        .iter()
        .find(|entry| matches!(entry.action, TrayAction::OpenApprovalPrompt { .. }))
        .unwrap();
    let approval_id = properties
        .iter()
        .find(|(_, props)| {
            props
                .get("label")
                .and_then(|value| <&str>::try_from(value).ok())
                == Some(&approval.label)
        })
        .unwrap()
        .0;
    let click = |id| {
        block_on(client.call_method(
            Some(name.as_str()),
            MENU_PATH,
            Some("com.canonical.dbusmenu"),
            "Event",
            &(id, "clicked", Variant::from(0_i32), 0_u32),
        ))
    };
    click(status_id).unwrap();
    assert!(session.clicks.try_recv().is_err());
    click(approval_id).unwrap();
    assert_eq!(session.clicks.try_recv().unwrap().action, approval.action);

    let agent_menu = build_tray_menu(&tray, Locale::EnUs, true, &limits);
    block_on(session.update(&tray, &tray.status_line, &agent_menu, Locale::EnUs)).unwrap();
    assert!(click(approval_id).is_err());
    assert!(session.clicks.try_recv().is_err());
    drop(watcher);
    assert!(
        !block_on(session.update(&tray, &tray.status_line, &agent_menu, Locale::EnUs)).unwrap()
    );
}
