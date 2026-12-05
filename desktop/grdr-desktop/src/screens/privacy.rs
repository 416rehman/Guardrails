// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::MessageKey;
use grdr_ui_model::say;
use rune::{El, col, icon, row, spacer, text};

use crate::icons;
use crate::kit::{DesktopApp, ledger_header, status_pill_with_icon};
use crate::theme::{StudioTheme, icon_size, radius, space};
use crate::viz::{elevated_card, flow_connector, flow_stage_node};
use crate::words::{tr, tr_with};

#[must_use]
pub fn render(app: &DesktopApp, t: &StudioTheme) -> El {
    let vm = &app.vm.privacy;
    let locale = app.vm.preferences.locale;
    let standalone = vm.managed_org.is_none();
    let not_reported = say(locale, MessageKey::CommonStateNotReported, &[]);
    let not_applicable = say(locale, MessageKey::CommonStateNotApplicable, &[]);
    let missing = |reason: MessageKey| {
        let value = if standalone {
            not_applicable.clone()
        } else {
            not_reported.clone()
        };
        (value, Some(say(locale, reason, &[])))
    };
    let rows = [
        (
            tr(MessageKey::DesktopPrivacyRowRegime),
            (vm.privacy_profile_label.clone(), None),
            &icons::SHIELD_CHECK,
        ),
        (
            tr(MessageKey::DesktopPrivacyRowCapture),
            (vm.capture_scope.clone(), None),
            &icons::EYE,
        ),
        (
            tr(MessageKey::DesktopPrivacyRowRetention),
            vm.local_retention_days.map_or_else(
                || {
                    (
                        not_reported.clone(),
                        Some(say(locale, MessageKey::UiPrivacyReasonRetention, &[])),
                    )
                },
                |days| {
                    (
                        tr_with(
                            MessageKey::DesktopPrivacyRetentionDays,
                            &[("days", &days.to_string())],
                        ),
                        None,
                    )
                },
            ),
            &icons::HARD_DRIVE,
        ),
        (
            tr(MessageKey::DesktopPrivacyRowHolds),
            vm.legal_hold_count.map_or_else(
                || missing(MessageKey::UiPrivacyReasonHolds),
                |count| {
                    (
                        tr_with(
                            MessageKey::DesktopPrivacyHoldsActive,
                            &[("count", &count.to_string())],
                        ),
                        None,
                    )
                },
            ),
            &icons::LOCK,
        ),
        (
            tr(MessageKey::DesktopPrivacyRowReads),
            vm.reidentification_reads.map_or_else(
                || missing(MessageKey::UiPrivacyReasonReads),
                |count| {
                    (
                        tr_with(
                            MessageKey::DesktopPrivacyReadsQuarter,
                            &[("count", &count.to_string())],
                        ),
                        None,
                    )
                },
            ),
            &icons::EYE,
        ),
        (
            tr(MessageKey::DesktopPrivacyRowEgress),
            (vm.telemetry_destination.clone(), None),
            &icons::GLOBE,
        ),
        (
            tr(MessageKey::DesktopPrivacyRowReaders),
            (
                vm.managed_org
                    .clone()
                    .unwrap_or_else(|| tr(MessageKey::DesktopPrivacyReadersNone)),
                None,
            ),
            &icons::KEY,
        ),
    ];

    let agent_summary = if app.vm.home.agents.is_empty() {
        tr(MessageKey::DesktopPrivacyLocalAgents)
    } else {
        let names: Vec<&str> = app
            .vm
            .home
            .agents
            .iter()
            .take(2)
            .map(|a| a.name.as_str())
            .collect();
        let extra = app.vm.home.agents.len().saturating_sub(names.len());
        let joined = names.join(", ");
        if extra > 0 {
            tr_with(
                MessageKey::DesktopPrivacyAgentsMore,
                &[("names", &joined), ("extra", &extra.to_string())],
            )
        } else {
            joined
        }
    };

    let data_flow = elevated_card(
        "privacy-flow-stage",
        radius::lg(),
        t,
        row()
            .w_full()
            .padding(space::md())
            .gap(space::sm())
            .items_stretch()
            .center_y()
            .child(flow_stage_node(
                &icons::TERMINAL,
                &tr(MessageKey::DesktopPrivacyStageAgent),
                &agent_summary,
                t.c.ink_primary,
                t,
            ))
            .child(flow_connector(t))
            .child(flow_stage_node(
                &icons::SHIELD_CHECK,
                &tr(MessageKey::DesktopPrivacyStagePolicy),
                &tr(MessageKey::DesktopPrivacyStagePolicyNote),
                t.c.accent,
                t,
            ))
            .child(flow_connector(t))
            .child(flow_stage_node(
                &icons::HARD_DRIVE,
                &tr(MessageKey::DesktopPrivacyStageReceipts),
                &tr(MessageKey::DesktopPrivacyStageReceiptsNote),
                t.c.allow,
                t,
            ))
            .child(flow_connector(t))
            .child(flow_stage_node(
                &icons::CIRCLE_OFF,
                &tr(MessageKey::DesktopPrivacyStageEgress),
                &tr(
                    if matches!(
                        vm.view_state,
                        grdr_ui_model::ViewState::Loading
                            | grdr_ui_model::ViewState::Unreachable
                            | grdr_ui_model::ViewState::Unavailable
                            | grdr_ui_model::ViewState::Error
                    ) {
                        MessageKey::DesktopPrivacyEgressOffline
                    } else if vm.managed_org.is_some() {
                        MessageKey::DesktopPrivacyEgressOrg
                    } else {
                        MessageKey::DesktopPrivacyEgressStandalone
                    },
                ),
                t.c.ink_secondary,
                t,
            )),
    )
    .w_full();

    let mut table = col().w_full().gap(space::xs()).child(ledger_header(
        &tr(MessageKey::DesktopPrivacyGuaranteesHeader),
        &tr(MessageKey::DesktopPrivacyGuaranteesNote),
        t,
    ));

    for (label, (value, reason), glyph) in rows {
        let mut value_col = col()
            .items_end()
            .gap(space::xs())
            .child(text(value).font(t.caption).color(t.c.ink_secondary));
        if let Some(reason) = reason {
            value_col = value_col.child(text(reason).font(t.caption).color(t.c.ink_muted));
        }
        table = table.child(
            row()
                .w_full()
                .pt(space::md())
                .pb(space::md())
                .center_y()
                .gap(space::sm())
                .child(icon(glyph, icon_size::lg()).color(t.c.ink_muted))
                .child(text(label).font(t.body_strong).color(t.c.ink_primary))
                .child(spacer())
                .child(value_col),
        );
    }

    let mut disclosure_card_body = col().w_full().padding(space::md()).gap(space::sm());
    for line in &vm.quarterly_disclosures {
        disclosure_card_body = disclosure_card_body.child(
            row()
                .gap(space::sm())
                .center_y()
                .child(icon(&icons::LIST, icon_size::md()).color(t.c.accent))
                .child(text(line).font(t.caption).color(t.c.ink_primary)),
        );
    }

    col()
        .key("screen-privacy")
        .w_full()
        .gap(space::md())
        .child(
            text(&vm.disclosure_header)
                .font(t.display_headline)
                .color(t.c.ink_primary),
        )
        .child(
            row()
                .gap(space::sm())
                .center_y()
                .child(status_pill_with_icon(
                    &tr(MessageKey::DesktopPrivacyLocalOnly),
                    Some(&icons::LOCK),
                    t.c.allow_bg,
                    t.c.allow,
                    t,
                ))
                .child(
                    text(tr_with(
                        MessageKey::DesktopPrivacyStaysLocal,
                        &[("brand", grdr_strings::BRAND_SHORT_NAME)],
                    ))
                    .font(t.body)
                    .color(t.c.ink_secondary),
                ),
        )
        .child(ledger_header(
            &tr(MessageKey::DesktopPrivacyPipelineHeader),
            &tr(MessageKey::DesktopPrivacyPipelineNote),
            t,
        ))
        .child(data_flow)
        .child(table)
        .child(ledger_header(
            &tr(MessageKey::DesktopPrivacyDisclosureHeader),
            &tr(if vm.managed_org.is_some() {
                MessageKey::DesktopPrivacyDisclosureOrg
            } else {
                MessageKey::DesktopPrivacyDisclosureStandalone
            }),
            t,
        ))
        .child(
            elevated_card(
                "privacy-disclosure-card",
                radius::lg(),
                t,
                disclosure_card_body,
            )
            .w_full(),
        )
}
