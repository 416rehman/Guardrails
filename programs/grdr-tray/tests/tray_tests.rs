// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::Locale;
use grdr_tray::ipc::{TrayError, poll_daemon_or_offline, unreachable_reason};
use grdr_tray::shell::{
    AutostartPlan, NativeOsTrayShell, NotificationBudgetTracker, RecordingTrayShell, TrayAction,
    TrayShell, autostart_plan, autostart_spec, autostart_spec_for_platform, build_tray_menu,
    menu_divider_after,
};
use grdr_tray::{DeepLinkTarget, parse_deep_link, select_render_tier};
use grdr_ui_model::{
    AppVm, DeviceSurfaceState, NotificationCandidate, NotificationKind, PauseState, RenderTier,
    RouteId, coalesce_notifications, kill_switch_approval_args,
};
use grdr_wire::limits::embedded_limits;
use grdr_wire::peer_auth::Profile;

#[test]
fn render_tier_selection_falls_back_gracefully() {
    assert_eq!(select_render_tier(false, true, false), RenderTier::Full);
    assert_eq!(select_render_tier(false, false, false), RenderTier::Lite);
    assert_eq!(select_render_tier(true, true, false), RenderTier::Web);
    assert_eq!(select_render_tier(false, true, true), RenderTier::Web);
}

#[test]
fn deep_links_route_or_reject_fail_closed() {
    assert_eq!(
        parse_deep_link("grdr://open/settings.privacy"),
        Ok(DeepLinkTarget::Route(RouteId::SettingsPrivacy))
    );
    assert_eq!(
        parse_deep_link("grdr://open/activity.sessions"),
        Ok(DeepLinkTarget::Route(RouteId::ActivitySessions))
    );
    assert_eq!(
        parse_deep_link("grdr://open/activity/rcpt-7"),
        Ok(DeepLinkTarget::Route(RouteId::Activity))
    );
    assert_eq!(
        parse_deep_link("grdr://open/"),
        Ok(DeepLinkTarget::Route(RouteId::Home))
    );
    for unknown in [
        "grdr://open/privacy",
        "grdr://open/sessions",
        "grdr://open/../escape",
        "grdr://open/respond.findings",
    ] {
        assert!(
            matches!(parse_deep_link(unknown), Err(TrayError::InvalidDeepLink(_))),
            "{unknown} must not open"
        );
    }
    assert_eq!(
        parse_deep_link("grdr://approval/rcpt-99"),
        Ok(DeepLinkTarget::Approval("rcpt-99".to_owned()))
    );
    assert!(matches!(
        parse_deep_link("grdr://approval/--flag-inject"),
        Err(TrayError::InvalidDeepLink(_))
    ));
    assert!(matches!(
        parse_deep_link("grdr://approval/bad id"),
        Err(TrayError::InvalidDeepLink(_))
    ));
    assert!(matches!(
        parse_deep_link("https://evil.example"),
        Err(TrayError::InvalidDeepLink(_))
    ));
}

#[test]
fn tray_menu_places_status_pending_privacy_and_snooze_in_order() {
    let vm = AppVm::demo();
    let tray = vm.tray_vm();
    let menu = build_tray_menu(
        &tray,
        Locale::EnUs,
        false,
        &embedded_limits().expect("limits"),
    );
    assert_eq!(menu[0].id, "status");
    assert!(!menu[0].enabled);
    assert_eq!(menu[1].id, "pending-apr-demo-01");
    assert!(!menu[1].label.contains("sandboxed"));
    assert!(matches!(
        menu[1].action,
        TrayAction::OpenApprovalPrompt { .. }
    ));

    let mut sandboxed_tray = tray.clone();
    sandboxed_tray.pending_approvals[0].requested_by = grdr_model::RequesterContainment::Contained;
    let sandboxed_menu = build_tray_menu(
        &sandboxed_tray,
        Locale::EnUs,
        false,
        &embedded_limits().expect("limits"),
    );
    assert!(sandboxed_menu[1].label.contains("sandboxed"));

    let privacy_idx = menu
        .iter()
        .position(|e| e.action == TrayAction::OpenPrivacy)
        .expect("privacy entry present");
    assert!(privacy_idx <= 4);

    let agent_menu = build_tray_menu(
        &tray,
        Locale::EnUs,
        true,
        &embedded_limits().expect("limits"),
    );
    let pending_agent = agent_menu
        .iter()
        .find(|e| e.id == "pending-apr-demo-01")
        .expect("pending row present");
    assert!(!pending_agent.enabled);
}

#[test]
fn notification_budget_coalesces_and_throttles_duplicate_block_toasts() {
    let candidates = vec![
        NotificationCandidate {
            rule_id: "essentials.cred-store.read".to_owned(),
            target_digest: "sha256:1111".to_owned(),
            session_id: "sess-a".to_owned(),
            kind: NotificationKind::ActionBlocked,
            reference: "r1".to_owned(),
            is_shown_in_prompt: false,
            rule_title: "Guard credential stores".to_owned(),
            requested_by: grdr_model::RequesterContainment::Standard,
        },
        NotificationCandidate {
            rule_id: "essentials.cred-store.read".to_owned(),
            target_digest: "sha256:1111".to_owned(),
            session_id: "sess-a".to_owned(),
            kind: NotificationKind::ActionBlocked,
            reference: "r2".to_owned(),
            is_shown_in_prompt: false,
            rule_title: "Guard credential stores".to_owned(),
            requested_by: grdr_model::RequesterContainment::Standard,
        },
    ];
    let limits = embedded_limits().expect("limits");
    let mut tracker = NotificationBudgetTracker::new(limits.block_toast_cooldown_s);
    let first = tracker.filter_due(coalesce_notifications(&candidates), 1_000);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].count, 2);
    assert!(!first[0].title.contains("/Users/"));

    let within_10m = tracker.filter_due(coalesce_notifications(&candidates), 1_300);
    assert!(within_10m.is_empty());

    let after_10m = tracker.filter_due(coalesce_notifications(&candidates), 1_700);
    assert_eq!(after_10m.len(), 1);

    let mut shell = RecordingTrayShell::default();
    let _ = shell.emit_notification(&first[0]);
    assert_eq!(shell.sent_notifications.len(), 1);
}

#[test]
fn offline_tray_poll_and_autostart_work_cleanly() {
    let polled = poll_daemon_or_offline(Profile::User, Some("nonexistent-tray-pipe"), false);
    assert!(!polled.daemon_connected);
    assert_ne!(polled.app.home.calls_total, 169);

    let spec = autostart_spec("/usr/local/bin/grdr-tray").expect("autostart spec");
    assert!(spec.payload.contains("--run-mode"));
    assert!(spec.payload.contains("watch"));

    let mac_escaped = autostart_spec_for_platform("/Applications/A&B<Tray>/grdr-tray", "macos")
        .expect("macos autostart");
    assert!(mac_escaped.payload.contains("&amp;"));
    assert!(mac_escaped.payload.contains("&lt;"));
    assert!(!mac_escaped.payload.contains("<Tray>"));

    let linux_escaped = autostart_spec_for_platform("/opt/Guardrails $APP/bin/grdr-tray", "linux")
        .expect("linux autostart");
    assert!(linux_escaped.payload.contains("\\$APP"));
    assert!(linux_escaped.payload.contains("--run-mode watch"));

    assert!(autostart_spec_for_platform("/tmp/bad\nline", "linux").is_err());
    assert!(autostart_spec_for_platform(r#"C:\Program Files\a"b.exe"#, "windows").is_err());
    assert!(autostart_spec_for_platform("C:\\Program Files\\grdr-tray.exe", "windows").is_ok());

    let pause_args = kill_switch_approval_args(Locale::EnUs, false);
    assert!(
        pause_args
            .windows(2)
            .any(|w| w[0] == "--why" && !w[1].is_empty())
    );
    assert!(
        pause_args
            .windows(2)
            .any(|w| w == ["--kind", "confirm-widening"])
    );
    assert!(
        pause_args
            .windows(2)
            .any(|w| w[0] == "--rule-id" && !w[1].is_empty())
    );
    assert!(
        pause_args
            .windows(2)
            .any(|w| w[0] == "--canonical-call" && !w[1].is_empty())
    );
}

#[test]
fn native_shell_validates_snooze_routes_quit_and_menu_labels() {
    use grdr_tray::shell::NativeOsTrayShell;

    let mut shell = NativeOsTrayShell::new(Profile::User, Some("nonexistent-tray-pipe".to_owned()));
    assert!(!shell.should_quit());
    assert!(
        shell
            .launch_action(
                &TrayAction::SnoozeApprovals { minutes: 0 },
                RenderTier::Full
            )
            .is_err()
    );
    assert!(
        shell
            .launch_action(
                &TrayAction::SnoozeApprovals { minutes: 120 },
                RenderTier::Full
            )
            .is_err()
    );
    shell
        .launch_action(
            &TrayAction::SnoozeApprovals { minutes: 15 },
            RenderTier::Full,
        )
        .expect("15m snooze valid");
    assert!(
        shell
            .launch_action(
                &TrayAction::OpenApprovalPrompt {
                    request_id: "--inject-flag".to_owned(),
                },
                RenderTier::Full
            )
            .is_err()
    );
    assert!(
        serde_json::from_str::<TrayAction>(r#"{"action":"open_main_ui","route":"../escape"}"#)
            .is_err()
    );
    assert!(
        shell
            .launch_action(&TrayAction::CheckHealth, RenderTier::Full)
            .is_err()
    );
    shell
        .launch_action(&TrayAction::QuitTray, RenderTier::Full)
        .expect("quit tray marks loop exit");
    assert!(shell.should_quit());

    let vm = AppVm::demo();
    let menu = build_tray_menu(
        &vm.tray_vm(),
        Locale::EnUs,
        false,
        &embedded_limits().expect("limits"),
    );
    assert!(
        menu.iter()
            .any(|e| e.label == "Quit tray (protection keeps running)")
    );
    assert!(menu.iter().any(|e| e.id == "privacy-data"));
}

fn menu_for(
    pause_state: PauseState,
    agent_caller: bool,
    limits: &grdr_wire::limits::EmbeddedLimits,
) -> Vec<grdr_tray::shell::TrayMenuEntry> {
    let mut tray = AppVm::demo().tray_vm();
    tray.pause_state = pause_state;
    build_tray_menu(&tray, Locale::EnUs, agent_caller, limits)
}

#[test]
fn the_kill_switch_has_its_own_item_and_pause_is_gone() {
    let active = menu_for(
        PauseState::Active,
        false,
        &embedded_limits().expect("limits"),
    );
    let freeze = active
        .iter()
        .find(|e| e.id == "kill-switch")
        .expect("kill switch item");
    assert_eq!(
        freeze.action,
        TrayAction::KillSwitchStepUp { resume: false }
    );
    assert!(freeze.enabled);
    assert!(!active.iter().any(|e| e.id == "pause-protection"));
    assert!(freeze.label.contains("Freeze"));

    let frozen = menu_for(
        PauseState::Paused,
        false,
        &embedded_limits().expect("limits"),
    );
    let resume = frozen
        .iter()
        .find(|e| e.id == "kill-switch")
        .expect("kill switch item");
    assert_eq!(resume.action, TrayAction::KillSwitchStepUp { resume: true });
    assert!(resume.label.contains("Resume"));
}

#[test]
fn a_disabled_snooze_item_says_why() {
    let frozen = menu_for(
        PauseState::Paused,
        false,
        &embedded_limits().expect("limits"),
    );
    let snooze: Vec<_> = frozen
        .iter()
        .filter(|e| e.id.starts_with("snooze-"))
        .collect();
    assert_eq!(snooze.len(), 1);
    assert!(
        snooze
            .iter()
            .all(|e| !e.enabled && e.label.contains("frozen"))
    );

    let agent = menu_for(
        PauseState::Active,
        true,
        &embedded_limits().expect("limits"),
    );
    assert!(
        agent
            .iter()
            .filter(|e| e.id.starts_with("snooze-"))
            .all(|e| !e.enabled && e.label.contains("agent session"))
    );
}

#[test]
fn the_status_line_names_the_state_once() {
    let vm = AppVm::demo();
    let state = vm.tray_vm().surface_state.label(Locale::EnUs);
    let menu = menu_for(
        PauseState::Active,
        false,
        &embedded_limits().expect("limits"),
    );
    let status = &menu.first().expect("status").label;
    assert_eq!(status.matches(&state).count(), 1);
}

#[test]
fn menu_divider_after_marks_status_privacy_and_kill_switch() {
    let menu = menu_for(
        PauseState::Active,
        false,
        &embedded_limits().expect("limits"),
    );
    let dividers: Vec<_> = menu
        .iter()
        .enumerate()
        .filter(|(idx, entry)| menu_divider_after(*idx, entry))
        .map(|(_, entry)| entry.id.as_str())
        .collect();
    assert_eq!(dividers, ["status", "privacy-data", "kill-switch"]);
}

#[test]
fn linux_autostart_spec_targets_grdr_tray_desktop() {
    let spec = autostart_spec_for_platform("/usr/bin/grdr-tray", "linux").expect("linux spec");
    assert_eq!(spec.os_target, "xdg-autostart");
    assert_eq!(spec.path_hint, "~/.config/autostart/grdr-tray.desktop");
    assert!(spec.payload.contains("--run-mode watch"));
    assert!(spec.payload.contains("X-GNOME-Autostart-enabled=true"));
}

#[test]
fn native_icon_lifecycle_and_rtl_menus_work_for_every_surface_state() {
    let mut shell = NativeOsTrayShell::new(Profile::User, None);
    assert_eq!(shell.native_status(), None);
    let tray = AppVm::demo().tray_vm();
    let limits = embedded_limits().expect("limits");
    let menu = build_tray_menu(&tray, Locale::EnUs, false, &limits);
    shell.sync_tray(&tray, &menu).expect("sync without icon");
    shell.enable_native_icon();
    assert!(
        shell
            .wait_for_action(std::time::Duration::from_millis(1))
            .is_none()
    );

    for surface_state in [
        DeviceSurfaceState::Protected,
        DeviceSurfaceState::RequestsOnly,
        DeviceSurfaceState::ScanOnly,
        DeviceSurfaceState::Degraded,
        DeviceSurfaceState::SafeMode,
        DeviceSurfaceState::Stale,
        DeviceSurfaceState::Snoozed,
    ] {
        let mut state_tray = tray.clone();
        state_tray.surface_state = surface_state;
        let rtl_menu = build_tray_menu(&state_tray, Locale::Ar, false, &limits);
        assert!(rtl_menu.iter().all(|entry| !entry.label.is_empty()));
        assert!(rtl_menu.iter().any(|entry| entry.id == "quit-tray"));
    }
}

#[test]
fn macos_autostart_spec_uses_brand_agent_label() {
    let brand = grdr_schema::brand::embedded().expect("embedded brand");
    let agent_label = &brand.os_identity.macos_agent_label;
    let spec = grdr_tray::shell::autostart_spec_for_platform("/usr/local/bin/grdr-tray", "macos")
        .expect("macos autostart spec");
    assert_eq!(
        spec.path_hint,
        format!("~/Library/LaunchAgents/{agent_label}.plist")
    );
    assert!(
        spec.payload
            .contains(&format!("<key>Label</key><string>{agent_label}</string>")),
        "expected brand label `{agent_label}` in plist payload: {}",
        spec.payload
    );
    let legacy_agent_prefix = ["io", "guardrails"].join(".");
    assert!(
        !spec.path_hint.contains(&legacy_agent_prefix)
            && !spec.payload.contains(&legacy_agent_prefix),
        "unexpected non-brand legacy agent prefix `{legacy_agent_prefix}` in macOS autostart spec"
    );
}

#[test]
fn a_packaged_windows_tray_leaves_autostart_to_the_package_startup_task() {
    let exe = r"C:\Program Files\WindowsApps\pkg\grdr-tray.exe";
    let pkg_name = &grdr_schema::brand::embedded()
        .expect("embedded brand")
        .os_identity
        .windows_package_name;
    let full_name = format!("{pkg_name}_1.0.0.0_x64__abc");
    let packaged = autostart_plan(exe, "windows", Some(&full_name)).expect("packaged plan");
    assert_eq!(
        packaged,
        AutostartPlan::Package {
            package_full_name: full_name
        }
    );
    let json = serde_json::to_value(&packaged).expect("plan json");
    assert_eq!(json["owner"], "package");
    assert!(
        json.get("payload").is_none(),
        "no registry entry is described"
    );

    for bad in [
        "Other.Vendor_1.0.0.0_x64__abc",
        pkg_name.as_str(),
        &format!("{pkg_name}_"),
        &format!("{pkg_name}Evil_1.0.0.0_x64__abc"),
    ] {
        let fallback = autostart_plan(exe, "windows", Some(bad)).expect("spoofed fallback");
        assert!(
            matches!(fallback, AutostartPlan::Tray(_)),
            "spoofed identity {bad:?} must not claim package ownership"
        );
    }

    let unpackaged = autostart_plan(exe, "windows", None).expect("unpackaged plan");
    let AutostartPlan::Tray(spec) = unpackaged else {
        panic!("an unpackaged tray keeps its own autostart entry");
    };
    assert_eq!(spec.os_target, "windows-run-key");

    let linux = autostart_plan("/usr/bin/grdr-tray", "linux", Some("ignored")).expect("linux plan");
    assert!(matches!(linux, AutostartPlan::Tray(_)));
}

#[test]
fn a_daemon_refusal_is_the_reason_the_tray_shows_when_nothing_answers() {
    let dir = std::env::temp_dir().join(format!("grdr-tray-refusal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("state dir");
    let err = TrayError::DaemonIpc("no pipe".to_owned());
    assert_eq!(unreachable_reason(&dir, &err), err.to_string());

    grdr_wire::host_refusal::write_host_refusal(
        &dir,
        &grdr_wire::host_refusal::HostRefusal {
            code: "GRDR-DAEM-0025".to_owned(),
            detail: "multi-session host\u{1b}[31m".to_owned(),
        },
    )
    .expect("write refusal");
    let shown = unreachable_reason(&dir, &err);
    assert!(shown.starts_with("GRDR-DAEM-0025: multi-session host"));
    assert!(!shown.contains('\u{1b}'), "terminal escapes are stripped");
    let _ = std::fs::remove_dir_all(&dir);
}
