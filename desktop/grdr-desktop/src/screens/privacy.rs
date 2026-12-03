// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::MessageKey;
use grdr_ui_model::say;
use rune::{El, col, icon, row, spacer, text};

use crate::icons;
use crate::kit::{DesktopApp, ledger_header, status_pill_with_icon};
use crate::theme::{StudioTheme, space};
use crate::viz::{elevated_card, flow_connector, flow_stage_node};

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
            "Privacy regime",
            (vm.privacy_profile_label.clone(), None),
            &icons::SHIELD_CHECK,
        ),
        (
            "Capture level",
            (vm.capture_scope.clone(), None),
            &icons::EYE,
        ),
        (
            "Local retention",
            vm.local_retention_days.map_or_else(
                || {
                    (
                        not_reported.clone(),
                        Some(say(locale, MessageKey::UiPrivacyReasonRetention, &[])),
                    )
                },
                |days| (format!("{days} days on this endpoint"), None),
            ),
            &icons::HARD_DRIVE,
        ),
        (
            "Active legal holds",
            vm.legal_hold_count.map_or_else(
                || missing(MessageKey::UiPrivacyReasonHolds),
                |count| (format!("{count} active"), None),
            ),
            &icons::LOCK,
        ),
        (
            "Remote reads of your data",
            vm.reidentification_reads.map_or_else(
                || missing(MessageKey::UiPrivacyReasonReads),
                |count| (format!("{count} this quarter"), None),
            ),
            &icons::EYE,
        ),
        (
            "Telemetry egress",
            (vm.telemetry_destination.clone(), None),
            &icons::GLOBE,
        ),
        (
            "Organisation readers",
            (
                vm.managed_org
                    .clone()
                    .unwrap_or_else(|| "None (standalone mode)".to_owned()),
                None,
            ),
            &icons::KEY,
        ),
    ];

    let agent_summary = if app.vm.home.agents.is_empty() {
        "Local coding agents".to_owned()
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
            format!("{joined} (+{extra} more)")
        } else {
            joined
        }
    };

    let data_flow = elevated_card(
        "privacy-flow-stage",
        12.0,
        t,
        row()
            .w_full()
            .padding(space::md())
            .gap(space::sm())
            .items_stretch()
            .center_y()
            .child(flow_stage_node(
                &icons::TERMINAL,
                "1. Agent actions",
                &agent_summary,
                t.c.ink_primary,
                t,
            ))
            .child(flow_connector(t))
            .child(flow_stage_node(
                &icons::SHIELD_CHECK,
                "2. Policy check",
                "Evaluated locally",
                t.c.accent,
                t,
            ))
            .child(flow_connector(t))
            .child(flow_stage_node(
                &icons::HARD_DRIVE,
                "3. Local receipts",
                "Signed log on disk",
                t.c.allow,
                t,
            ))
            .child(flow_connector(t))
            .child(flow_stage_node(
                &icons::CIRCLE_OFF,
                "4. External egress",
                if matches!(
                    vm.view_state,
                    grdr_ui_model::ViewState::Loading
                        | grdr_ui_model::ViewState::Unreachable
                        | grdr_ui_model::ViewState::Unavailable
                        | grdr_ui_model::ViewState::Error
                ) {
                    "Local only while the service is offline"
                } else if vm.managed_org.is_some() {
                    "Org audit summaries only"
                } else {
                    "Local-only (standalone)"
                },
                t.c.ink_secondary,
                t,
            )),
    )
    .w_full();

    let mut table = col().w_full().gap(space::xs()).child(ledger_header(
        "Privacy guarantees",
        "Cannot be disabled",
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
                .child(icon(glyph, 15.0).color(t.c.ink_muted))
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
                .child(icon(&icons::LIST, 13.0).color(t.c.accent))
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
                    "Local only",
                    Some(&icons::LOCK),
                    t.c.allow_bg,
                    t.c.allow,
                    t,
                ))
                .child(
                    text(format!(
                        "{} prompts stay local unless you explicitly join an organisation.",
                        grdr_strings::BRAND_SHORT_NAME
                    ))
                    .font(t.body)
                    .color(t.c.ink_secondary),
                ),
        )
        .child(ledger_header(
            "Data handling pipeline",
            "Zero remote content route",
            t,
        ))
        .child(data_flow)
        .child(table)
        .child(ledger_header(
            "Quarterly disclosure",
            if vm.managed_org.is_some() {
                "Dual-approver legal holds and unmasks"
            } else {
                "Standalone local transparency"
            },
            t,
        ))
        .child(elevated_card("privacy-disclosure-card", 10.0, t, disclosure_card_body).w_full())
}
