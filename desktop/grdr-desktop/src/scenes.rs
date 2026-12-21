// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Fixture scenes for screenshots. Built only with the `dev-scenes` feature, never in a release.

use grdr_model::RequesterContainment;
use grdr_strings::Locale;
use grdr_ui_model::{
    AppVm, ClusterVerdict, InstallProfile, Intent, OsKind, ReviewClusterVm, Screen, ThemeChoice,
    ViewState, degraded_text, reduce,
};

use crate::SceneSpec;
use crate::ipc_client::EffectFailure;

pub const SCENES: &[SceneSpec] = &[
    ("home-light", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::Home;
        s.vm.preferences.theme = ThemeChoice::Light;
    }),
    ("home-dark", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::Home;
        s.vm.preferences.theme = ThemeChoice::Dark;
    }),
    ("first-run", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::FirstRun;
        s.vm.preferences.theme = ThemeChoice::Light;
    }),
    ("activity", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::MyActivity;
        s.vm.preferences.theme = ThemeChoice::Light;
    }),
    ("why-card", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::MyActivity;
        s.vm.preferences.theme = ThemeChoice::Light;
        s.vm.activity.inspected_receipt_ref = Some("8F2KQ-M41TZW".to_owned());
    }),
    ("rules", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::Rules;
        s.vm.preferences.theme = ThemeChoice::Light;
    }),
    ("privacy", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::Privacy;
        s.vm.preferences.theme = ThemeChoice::Light;
    }),
    ("settings", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::Settings;
        s.vm.preferences.theme = ThemeChoice::Light;
    }),
    ("home-degraded", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::Home;
        let text = degraded_text(
            Locale::EnUs,
            "sensor-reduced:windows-etw:etw_providers_failed",
        );
        s.vm.home.view_state = ViewState::Degraded;
        s.vm.home.summary_line = text.sentence.clone();
        s.vm.home.status_detail = Some(text.detail);
    }),
    ("settings-read-only", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::Settings;
        s.vm.agent_caller = true;
        s.vm.settings.view_state = ViewState::ReadOnlyAgent;
    }),
    ("activity-other-pack", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::MyActivity;
        s.vm.activity.review_clusters.insert(
            0,
            ReviewClusterVm {
                id: "rev-03".to_owned(),
                rule_id: "acme.web-posts".to_owned(),
                rule_title: "Ask before posting to the web".to_owned(),
                bucket_label: "Send a network request".to_owned(),
                verdict: ClusterVerdict::Held,
                occurrence_count: 1,
                target_preview: "https://api.example.test/v1/notes".to_owned(),
                receipt_ref: "5H2NW-C93KQD".to_owned(),
                decided: false,
            },
        );
    }),
    ("settings-failure-notice", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::Settings;
        let raw = r"GRDR-DESK-0002: endpoint unavailable: \\.\pipe\grdr-user-1 (sibling binary C:\Users\dev\grdr.exe failed trust check)";
        s.last_notice = Some(EffectFailure::Raw(raw.to_owned()).notice(Locale::EnUs));
    }),
    ("home-unreachable", |s| {
        s.vm = AppVm::unreachable(
            InstallProfile::Protected,
            OsKind::from_os_str(std::env::consts::OS),
            "workstation-local".to_owned(),
            "GRDR-IPC-0001: Local daemon pipe unavailable".to_owned(),
            Vec::new(),
        );
        s.vm.screen = Screen::Home;
        s.vm.preferences.theme = ThemeChoice::Light;
    }),
    ("home-sandboxed-approval", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::Home;
        s.vm.preferences.theme = ThemeChoice::Light;
        if let Some(apr) = s.vm.home.pending_approvals.first_mut() {
            apr.requested_by = RequesterContainment::Contained;
        }
    }),
    ("settings-widening", |s| {
        s.vm = AppVm::demo();
        s.vm.screen = Screen::Settings;
        let _ = reduce(
            &mut s.vm,
            Intent::SelectInstallProfile(InstallProfile::User),
        );
    }),
];
