// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ui_model::{ContrastMode, InstallProfile, Intent, MotionMode, PauseState, ThemeChoice};
use rune::{El, Tx, col, icon, row, spacer, text};
use rune_kit::SegmentedControl;

use crate::icons;
use crate::kit::{DesktopApp, ledger_header, primary_button, secondary_button, status_pill};
use crate::theme::StudioTheme;
use crate::viz::attention_card;

#[must_use]
pub fn render(app: &DesktopApp, t: &StudioTheme) -> El {
    let prefs = &app.vm.preferences;
    let settings = &app.vm.settings;

    let profile_idx = match settings.install_profile {
        InstallProfile::Protected => Some(0),
        InstallProfile::User => Some(1),
    };
    let theme_idx = match prefs.theme {
        ThemeChoice::Light => Some(0),
        ThemeChoice::Dark => Some(1),
    };
    let contrast_idx = match prefs.contrast {
        ContrastMode::Standard => Some(0),
        ContrastMode::High => Some(1),
    };
    let motion_idx = match prefs.motion {
        MotionMode::Standard => Some(0),
        MotionMode::Reduced => Some(1),
    };

    let profile_ctrl = SegmentedControl::new(&["Protected", "User mode"], profile_idx)
        .label("Protection profile")
        .fit()
        .on_pick(|s: &mut DesktopApp, idx: usize, _: &mut Tx| {
            let p = if idx == 0 {
                InstallProfile::Protected
            } else {
                InstallProfile::User
            };
            s.dispatch(Intent::SelectInstallProfile(p));
        })
        .build(&t.kit);

    let theme_ctrl = SegmentedControl::new(&["Light", "Dark"], theme_idx)
        .label("Appearance theme")
        .fit()
        .on_pick(|s: &mut DesktopApp, idx: usize, _: &mut Tx| {
            let want_dark = idx == 1;
            let is_dark = matches!(s.vm.preferences.theme, ThemeChoice::Dark);
            if want_dark != is_dark {
                s.dispatch(Intent::ToggleTheme);
            }
        })
        .build(&t.kit);

    let contrast_ctrl = SegmentedControl::new(&["Standard", "High contrast"], contrast_idx)
        .label("Contrast mode")
        .fit()
        .on_pick(|s: &mut DesktopApp, idx: usize, _: &mut Tx| {
            let want_high = idx == 1;
            let is_high = matches!(s.vm.preferences.contrast, ContrastMode::High);
            if want_high != is_high {
                s.dispatch(Intent::ToggleContrast);
            }
        })
        .build(&t.kit);

    let motion_ctrl = SegmentedControl::new(&["Standard", "Reduced"], motion_idx)
        .label("Motion mode")
        .fit()
        .on_pick(|s: &mut DesktopApp, idx: usize, _: &mut Tx| {
            let want_reduced = idx == 1;
            let is_reduced = matches!(s.vm.preferences.motion, MotionMode::Reduced);
            if want_reduced != is_reduced {
                s.dispatch(Intent::ToggleMotion);
            }
        })
        .build(&t.kit);

    let rows = col()
        .w_full()
        .gap(4.0)
        .child(ledger_header(
            "Preferences",
            &format!("Sync: {}", settings.last_sync_label),
            t,
        ))
        .child(
            row()
                .w_full()
                .pt(10.0)
                .pb(10.0)
                .center_y()
                .gap(10.0)
                .child(icon(&icons::SHIELD_CHECK, 15.0).color(t.c.ink_muted))
                .child(
                    text("Protection profile")
                        .font(t.body_strong)
                        .color(t.c.ink_primary),
                )
                .child(spacer())
                .child(profile_ctrl),
        )
        .child(
            row()
                .w_full()
                .pt(10.0)
                .pb(10.0)
                .center_y()
                .gap(10.0)
                .child(icon(&icons::SUN, 15.0).color(t.c.ink_muted))
                .child(
                    text("Appearance")
                        .font(t.body_strong)
                        .color(t.c.ink_primary),
                )
                .child(spacer())
                .child(theme_ctrl),
        )
        .child(
            row()
                .w_full()
                .pt(10.0)
                .pb(10.0)
                .center_y()
                .gap(10.0)
                .child(icon(&icons::EYE, 15.0).color(t.c.ink_muted))
                .child(text("Contrast").font(t.body_strong).color(t.c.ink_primary))
                .child(spacer())
                .child(contrast_ctrl),
        )
        .child(
            row()
                .w_full()
                .pt(10.0)
                .pb(10.0)
                .center_y()
                .gap(10.0)
                .child(icon(&icons::ACTIVITY, 15.0).color(t.c.ink_muted))
                .child(text("Motion").font(t.body_strong).color(t.c.ink_primary))
                .child(spacer())
                .child(motion_ctrl),
        )
        .child(
            row()
                .w_full()
                .pt(10.0)
                .pb(10.0)
                .center_y()
                .gap(10.0)
                .child(icon(&icons::GLOBE, 15.0).color(t.c.ink_muted))
                .child(text("Language").font(t.body_strong).color(t.c.ink_primary))
                .child(spacer())
                .child(status_pill(
                    prefs.locale.code(),
                    t.c.recessed,
                    t.c.ink_secondary,
                    t,
                )),
        );

    let mut grants_col = col().w_full().gap(6.0).child(ledger_header(
        "Active temporary grants",
        &format!("{} active", settings.active_grants.len()),
        t,
    ));
    if settings.active_grants.is_empty() {
        grants_col = grants_col.child(
            text("No temporary approval grants active.")
                .font(t.caption)
                .color(t.c.ink_secondary),
        );
    } else {
        for (idx, grant) in settings.active_grants.iter().enumerate() {
            let gid = grant.grant_id.clone();
            let btn_key = format!("revoke-grant-{idx}");
            grants_col = grants_col.child(
                row()
                    .w_full()
                    .pt(6.0)
                    .pb(6.0)
                    .center_y()
                    .gap(10.0)
                    .child(
                        col()
                            .grow(1.0)
                            .gap(2.0)
                            .child(
                                text(&grant.rule_id)
                                    .font(t.body_strong)
                                    .color(t.c.ink_primary),
                            )
                            .child(
                                text(format!(
                                    "{} · {} ({})",
                                    grant.scope_label,
                                    grdr_strings::sanitize_untrusted_text(&grant.target_preview),
                                    grant.expires_label
                                ))
                                .font(t.caption)
                                .color(t.c.ink_secondary),
                            ),
                    )
                    .child(secondary_button(&btn_key, "Revoke", t, move |s| {
                        s.dispatch(Intent::RevokeGrant {
                            grant_id: gid.clone(),
                        });
                    })),
            );
        }
    }

    let pause_btn_label = match settings.pause_state {
        PauseState::Active => "Pause protection",
        PauseState::PendingConfirm => "Confirm pause protection",
        PauseState::Paused => "Resume protection",
    };

    let mut root = col()
        .key("screen-settings")
        .w_full()
        .gap(20.0)
        .child(
            text("Settings")
                .font(t.display_headline)
                .color(t.c.ink_primary),
        )
        .child(
            text("Choose protection mode, accessibility contrast, manage grants, and run diagnostics.")
                .font(t.body)
                .color(t.c.ink_secondary),
        );

    if let Some(ref prop) = settings.pending_widening {
        root = root.child(
            attention_card(
                "settings-widening-card",
                12.0,
                t,
                row()
                    .w_full()
                    .padding(14.0)
                    .center_y()
                    .gap(12.0)
                    .child(
                        col()
                            .grow(1.0)
                            .gap(4.0)
                            .child(text(&prop.title).font(t.body_strong).color(t.c.ink_primary))
                            .child(
                                text(&prop.detail)
                                    .font(t.caption)
                                    .color(t.c.ink_secondary)
                                    .wrap(),
                            ),
                    )
                    .child(secondary_button("widen-cancel", "Keep Protected", t, |s| {
                        s.dispatch(Intent::DismissWidening);
                    }))
                    .child(primary_button("widen-confirm", "Confirm step-up", t, |s| {
                        s.dispatch(Intent::ConfirmWidening);
                    })),
            )
            .w_full(),
        );
    }

    root.child(rows).child(grants_col).child(
        row()
            .gap(12.0)
            .child(primary_button(
                "open-web-settings",
                "Open web console",
                t,
                |s| {
                    s.dispatch(Intent::OpenWebConsole {
                        route: "home".to_owned(),
                    });
                },
            ))
            .child(secondary_button(
                "run-diag-btn",
                "Run diagnostics",
                t,
                |s| {
                    s.dispatch(Intent::TriggerDiagnostics);
                },
            ))
            .child(secondary_button(
                "pause-prot-btn",
                pause_btn_label,
                t,
                |s| {
                    if s.vm.settings.pause_state == PauseState::PendingConfirm {
                        s.dispatch(Intent::ConfirmPauseProtection);
                    } else {
                        s.dispatch(Intent::TriggerPauseProtection);
                    }
                },
            )),
    )
}
