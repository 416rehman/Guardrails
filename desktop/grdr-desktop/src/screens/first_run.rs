// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::MessageKey;
use grdr_ui_model::{InstallProfile, Intent, SetupStepState, say};
use rune::{El, Tx, col, icon, row, spacer, text};
use rune_kit::SegmentedControl;

use crate::icons;
use crate::kit::{
    DesktopApp, ledger_header, primary_button, secondary_button, setup_progress, status_inline,
};
use crate::theme::{StudioTheme, icon_size, radius, space};
use crate::viz::{attention_card, elevated_card};
use crate::words::tr;

#[must_use]
pub fn render(app: &DesktopApp, t: &StudioTheme) -> El {
    let vm = &app.vm.first_run;
    let locale = app.vm.preferences.locale;
    let done = vm
        .steps
        .iter()
        .filter(|s| s.state == SetupStepState::Done)
        .count();
    let total = vm.steps.len();

    let selected = match vm.selected_profile {
        InstallProfile::Protected => Some(0),
        InstallProfile::User => Some(1),
    };

    let read_only = app.vm.agent_caller;
    let locked_state = if read_only {
        rune_kit::State::Disabled
    } else {
        rune_kit::State::Rest
    };
    let protected_name = say(locale, MessageKey::CommonModeProtected, &[]);
    let user_name = say(locale, MessageKey::CommonModeUser, &[]);
    let profile_picker =
        SegmentedControl::new(&[protected_name.as_str(), user_name.as_str()], selected)
            .label(say(locale, MessageKey::CommonProfileLabel, &[]))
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

    let mut list = col().w_full().gap(space::xs()).child(ledger_header(
        &tr(MessageKey::DesktopFirstRunStepsHeader),
        "",
        t,
    ));

    for step in &vm.steps {
        let (step_glyph, icon_color) = match step.state {
            SetupStepState::Done => (&icons::CHECK_CIRCLE, t.c.allow),
            SetupStepState::Pending | SetupStepState::NotChecked => (&icons::SHIELD, t.c.ink_muted),
        };
        let status_el = match step.state {
            SetupStepState::Done => status_inline(
                &tr(MessageKey::DesktopFirstRunStepDone),
                Some(&icons::CHECK_CIRCLE),
                t.c.allow,
                t,
            ),
            SetupStepState::Pending => status_inline(
                &tr(MessageKey::DesktopFirstRunStepPending),
                Some(&icons::ARROW_RIGHT),
                t.c.ink_muted,
                t,
            ),
            SetupStepState::NotChecked => status_inline(
                &tr(MessageKey::CommonStateNotChecked),
                Some(&icons::CIRCLE_OFF),
                t.c.ink_muted,
                t,
            ),
        };
        list = list.child(
            row()
                .w_full()
                .pt(space::sm())
                .pb(space::sm())
                .center_y()
                .gap(space::md())
                .child(icon(step_glyph, icon_size::lg()).color(icon_color))
                .child(
                    col()
                        .grow(1.0)
                        .gap(space::xs())
                        .child(text(&step.label).font(t.body_strong).color(t.c.ink_primary))
                        .child(text(&step.detail).font(t.caption).color(t.c.ink_secondary)),
                )
                .child(spacer())
                .child(status_el),
        );
    }

    let confirm_label = say(locale, MessageKey::UiSetupConfirmProfile, &[]);
    let recommendation = say(
        locale,
        MessageKey::UiSetupRecommendation,
        &[("profile", &protected_name)],
    );
    let mut root = col()
        .key("screen-first-run")
        .w_full()
        .gap(space::md())
        .child(
            text(tr(MessageKey::DesktopFirstRunTitle))
                .font(t.display_headline)
                .color(t.c.ink_primary),
        )
        .child(
            text(tr(MessageKey::DesktopFirstRunIntro))
                .font(t.body)
                .color(t.c.ink_secondary)
                .wrap()
                .w_full(),
        )
        .child(
            elevated_card(
                "first-run-stage",
                radius::lg(),
                t,
                col()
                    .w_full()
                    .padding(space::md())
                    .gap(space::sm())
                    .child(
                        row()
                            .w_full()
                            .center_y()
                            .gap(space::sm())
                            .child(icon(&icons::SHIELD_CHECK, icon_size::lg()).color(t.c.accent))
                            .child(
                                text(tr(MessageKey::DesktopFirstRunProgress))
                                    .font(t.body_strong)
                                    .color(t.c.ink_primary),
                            ),
                    )
                    .child(setup_progress(done, total, t)),
            )
            .w_full(),
        )
        .child(
            row()
                .gap(space::md())
                .center_y()
                .child(profile_picker)
                .child(
                    text(if read_only {
                        recommendation
                    } else {
                        String::new()
                    })
                    .font(t.caption)
                    .color(t.c.ink_secondary),
                )
                .child(if read_only {
                    crate::kit::locked_button("confirm-protection-btn", &confirm_label, t)
                } else {
                    primary_button("confirm-protection-btn", &confirm_label, t, |s| {
                        s.dispatch(Intent::ConfirmProtection);
                    })
                }),
        );

    if let Some(ref prop) = app.vm.pending_widening {
        let banner = attention_card(
            "first-run-widening",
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
                    "first-run-widen-cancel",
                    &tr(MessageKey::DesktopActionKeepProtected),
                    t,
                    |s| {
                        s.dispatch(Intent::DismissWidening);
                    },
                ))
                .child(primary_button(
                    "first-run-widen-confirm",
                    &tr(MessageKey::DesktopActionConfirmStepUp),
                    t,
                    |s| {
                        s.dispatch(Intent::ConfirmWidening);
                    },
                )),
        )
        .w_full();
        root = root.child(banner);
    }

    root.pb(space::lg()).child(list)
}
