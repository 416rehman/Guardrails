// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::MessageKey;
use grdr_ui_model::{
    ContrastMode, InstallProfile, Intent, MotionMode, PauseState, RouteId, ThemeChoice, say,
};
use rune::{El, Tx, col, icon, row, spacer, text};
use rune_kit::{SegmentedControl, State};

use crate::icons;
use crate::kit::{
    DesktopApp, count_text, ledger_header, locked_button, primary_button, secondary_button,
};
use crate::theme::{StudioTheme, icon_size, radius, space};
use crate::viz::attention_card;
use crate::words::{tr, tr_with};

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

    let read_only = app.vm.agent_caller;
    let locked_state = if read_only {
        State::Disabled
    } else {
        State::Rest
    };
    let locale = prefs.locale;
    let profile_label = say(locale, MessageKey::CommonProfileLabel, &[]);
    let protected_name = say(locale, MessageKey::CommonModeProtected, &[]);
    let user_name = say(locale, MessageKey::CommonModeUser, &[]);
    let profile_ctrl =
        SegmentedControl::new(&[protected_name.as_str(), user_name.as_str()], profile_idx)
            .label(profile_label.as_str())
            .segment_state(0, locked_state)
            .segment_state(1, locked_state)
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

    let theme_names = [
        tr(MessageKey::DesktopSettingsThemeLight),
        tr(MessageKey::DesktopSettingsThemeDark),
    ];
    let theme_refs: Vec<&str> = theme_names.iter().map(String::as_str).collect();
    let theme_ctrl = SegmentedControl::new(&theme_refs, theme_idx)
        .label(tr(MessageKey::DesktopSettingsThemeLabel))
        .fit()
        .on_pick(|s: &mut DesktopApp, idx: usize, _: &mut Tx| {
            let want_dark = idx == 1;
            let is_dark = matches!(s.vm.preferences.theme, ThemeChoice::Dark);
            if want_dark != is_dark {
                s.dispatch(Intent::ToggleTheme);
            }
        })
        .build(&t.kit);

    let contrast_names = [
        tr(MessageKey::DesktopSettingsContrastStandard),
        tr(MessageKey::DesktopSettingsContrastHigh),
    ];
    let contrast_refs: Vec<&str> = contrast_names.iter().map(String::as_str).collect();
    let contrast_ctrl = SegmentedControl::new(&contrast_refs, contrast_idx)
        .label(tr(MessageKey::DesktopSettingsContrastLabel))
        .fit()
        .on_pick(|s: &mut DesktopApp, idx: usize, _: &mut Tx| {
            let want_high = idx == 1;
            let is_high = matches!(s.vm.preferences.contrast, ContrastMode::High);
            if want_high != is_high {
                s.dispatch(Intent::ToggleContrast);
            }
        })
        .build(&t.kit);

    let motion_names = [
        tr(MessageKey::DesktopSettingsMotionStandard),
        tr(MessageKey::DesktopSettingsMotionReduced),
    ];
    let motion_refs: Vec<&str> = motion_names.iter().map(String::as_str).collect();
    let motion_ctrl = SegmentedControl::new(&motion_refs, motion_idx)
        .label(tr(MessageKey::DesktopSettingsMotionLabel))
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
        .gap(space::xs())
        .child(ledger_header(
            &tr(MessageKey::DesktopSettingsPreferences),
            &tr_with(
                MessageKey::DesktopSettingsSync,
                &[("label", &settings.last_sync_label)],
            ),
            t,
        ))
        .child(
            row()
                .w_full()
                .pt(space::sm())
                .pb(space::sm())
                .center_y()
                .gap(space::sm())
                .child(icon(&icons::SHIELD_CHECK, icon_size::lg()).color(t.c.ink_muted))
                .child(
                    text(profile_label.as_str())
                        .font(t.body_strong)
                        .color(t.c.ink_primary),
                )
                .child(spacer())
                .child(profile_ctrl),
        )
        .child(
            row()
                .w_full()
                .pt(space::sm())
                .pb(space::sm())
                .center_y()
                .gap(space::sm())
                .child(icon(&icons::SUN, icon_size::lg()).color(t.c.ink_muted))
                .child(
                    text(tr(MessageKey::DesktopSettingsRowAppearance))
                        .font(t.body_strong)
                        .color(t.c.ink_primary),
                )
                .child(spacer())
                .child(theme_ctrl),
        )
        .child(
            row()
                .w_full()
                .pt(space::sm())
                .pb(space::sm())
                .center_y()
                .gap(space::sm())
                .child(icon(&icons::EYE, icon_size::lg()).color(t.c.ink_muted))
                .child(
                    text(tr(MessageKey::DesktopSettingsRowContrast))
                        .font(t.body_strong)
                        .color(t.c.ink_primary),
                )
                .child(spacer())
                .child(contrast_ctrl),
        )
        .child(
            row()
                .w_full()
                .pt(space::sm())
                .pb(space::sm())
                .center_y()
                .gap(space::sm())
                .child(icon(&icons::ACTIVITY, icon_size::lg()).color(t.c.ink_muted))
                .child(
                    text(tr(MessageKey::DesktopSettingsRowMotion))
                        .font(t.body_strong)
                        .color(t.c.ink_primary),
                )
                .child(spacer())
                .child(motion_ctrl),
        );

    let mut grants_col = col().w_full().gap(space::sm()).child(ledger_header(
        &tr(MessageKey::DesktopSettingsGrantsHeader),
        &count_text(
            MessageKey::DesktopKitHeaderCountActive,
            settings.active_grants.len(),
        ),
        t,
    ));
    if settings.active_grants.is_empty() {
        grants_col = grants_col.child(
            text(tr(MessageKey::DesktopSettingsGrantsNone))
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
                    .pt(space::sm())
                    .pb(space::sm())
                    .center_y()
                    .gap(space::sm())
                    .child(
                        col()
                            .grow(1.0)
                            .gap(space::xs())
                            .child(
                                text(grdr_ui_model::rule_title_in(
                                    locale,
                                    &app.vm.rules.rules,
                                    &grant.rule_id,
                                ))
                                .font(t.body_strong)
                                .color(t.c.ink_primary),
                            )
                            .child(
                                text(grant_line(grant))
                                    .font(t.caption)
                                    .color(t.c.ink_secondary),
                            ),
                    )
                    .child(if read_only {
                        locked_button(&btn_key, &tr(MessageKey::DesktopActionRevoke), t)
                    } else {
                        secondary_button(
                            &btn_key,
                            &tr(MessageKey::DesktopActionRevoke),
                            t,
                            move |s| {
                                s.dispatch(Intent::RevokeGrant {
                                    grant_id: gid.clone(),
                                });
                            },
                        )
                    }),
            );
        }
    }

    let pause_btn_label = tr(match settings.pause_state {
        PauseState::Active => MessageKey::DesktopActionFreeze,
        PauseState::PendingConfirm => MessageKey::DesktopActionConfirmInDialog,
        PauseState::Paused => MessageKey::DesktopActionResume,
    });

    let mut root = col()
        .key("screen-settings")
        .w_full()
        .gap(space::md())
        .child(
            text(tr(MessageKey::NavSettings))
                .font(t.display_headline)
                .color(t.c.ink_primary),
        )
        .child(
            text(tr(MessageKey::DesktopSettingsTitleBlurb))
                .font(t.body)
                .color(t.c.ink_secondary),
        );

    if let Some(ref prop) = settings.pending_widening {
        root = root.child(
            attention_card(
                "settings-widening-card",
                radius::lg(),
                t,
                row()
                    .w_full()
                    .padding(space::md())
                    .center_y()
                    .gap(space::md())
                    .child(
                        col()
                            .grow(1.0)
                            .gap(space::xs())
                            .child(text(&prop.title).font(t.body_strong).color(t.c.ink_primary))
                            .child(
                                text(&prop.detail)
                                    .font(t.caption)
                                    .color(t.c.ink_secondary)
                                    .wrap(),
                            ),
                    )
                    .child(secondary_button(
                        "widen-cancel",
                        &tr(MessageKey::DesktopActionKeepProtected),
                        t,
                        |s| {
                            s.dispatch(Intent::DismissWidening);
                        },
                    ))
                    .child(primary_button(
                        "widen-confirm",
                        &tr(MessageKey::DesktopActionConfirmStepUp),
                        t,
                        |s| {
                            s.dispatch(Intent::ConfirmWidening);
                        },
                    )),
            )
            .w_full(),
        );
    }

    let pause_btn = if read_only {
        col()
            .gap(space::xs())
            .child(locked_button("pause-prot-btn", &pause_btn_label, t))
            .child(
                text(say(locale, MessageKey::DesktopFreezeOffAgent, &[]))
                    .font(t.caption)
                    .color(t.c.ink_secondary),
            )
    } else {
        secondary_button("pause-prot-btn", &pause_btn_label, t, |s| {
            if s.vm.settings.pause_state == PauseState::PendingConfirm {
                s.dispatch(Intent::ConfirmPauseProtection);
            } else {
                s.dispatch(Intent::TriggerPauseProtection);
            }
        })
    };

    root.child(rows).child(grants_col).child(
        row()
            .gap(space::md())
            .child(primary_button(
                "open-web-settings",
                &tr(MessageKey::DesktopActionOpenWebConsole),
                t,
                |s| {
                    s.dispatch(Intent::OpenWebConsole {
                        route: RouteId::Home,
                    });
                },
            ))
            .child(secondary_button(
                "run-diag-btn",
                &tr(MessageKey::DesktopActionRunDiagnostics),
                t,
                |s| {
                    s.dispatch(Intent::TriggerDiagnostics);
                },
            ))
            .child(pause_btn),
    )
}

/// "Scope · target", then the expiry in brackets when the grant has one beyond its scope.
fn grant_line(grant: &grdr_ui_model::ActiveGrantVm) -> String {
    let target = grdr_strings::sanitize_untrusted_text(&grant.target_preview);
    if grant.expires_label.is_empty() {
        format!("{} · {target}", grant.scope_label)
    } else {
        format!("{} · {target} ({})", grant.scope_label, grant.expires_label)
    }
}
