// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ui_model::{ActivityVm, Intent, Screen, SessionRowVm};
use rune::{El, col, icon, row, spacer, text};

use crate::icons;
use crate::kit::{
    ChipSurface, entity_link, quoted_box, quoted_chip, secondary_button, status_pill_with_icon,
};
use crate::theme::{StudioTheme, space};
use crate::viz::elevated_card;

#[must_use]
pub fn render_why_panel(
    ref_code: &str,
    vm: &ActivityVm,
    selected_session: Option<&SessionRowVm>,
    t: &StudioTheme,
) -> El {
    let matched_cluster = vm
        .review_clusters
        .iter()
        .find(|c| c.receipt_ref == ref_code);
    let direct_card = selected_session
        .and_then(|s| s.block_card.clone())
        .filter(|card| card.agent_told.contains(ref_code))
        .or_else(|| {
            vm.sessions
                .current_page()
                .into_iter()
                .filter_map(|s| s.block_card.clone())
                .find(|card| card.agent_told.contains(ref_code))
        });
    let cluster_card = matched_cluster.and_then(|cl| {
        selected_session
            .and_then(|s| s.block_card.clone())
            .filter(|card| card.rule_id == cl.rule_id)
            .or_else(|| {
                vm.sessions
                    .current_page()
                    .into_iter()
                    .filter_map(|s| s.block_card.clone())
                    .find(|card| card.rule_id == cl.rule_id)
            })
    });
    let (rule_id, pack_id, target_q, reason_text, agent_told) = if let Some(card) =
        direct_card.or(cluster_card)
    {
        (
            card.rule_id,
            card.pack_id,
            card.target_quoted,
            card.reason,
            card.agent_told,
        )
    } else if let Some(cluster) = matched_cluster {
        let count = cluster.occurrence_count;
        let event_word = if count == 1 { "event" } else { "events" };
        (
            cluster.rule_id.clone(),
            "grdr.essentials".to_owned(),
            cluster.target_preview.clone(),
            format!(
                "Rule {} matched {} local {} ({}).",
                cluster.rule_title, count, event_word, cluster.rule_id
            ),
            format!(
                "{brand} held {} [rule {}; ref {}].\nReason: Local policy enforcement.\nNext: Review policy or approve in {brand}.",
                cluster.target_preview,
                cluster.rule_id,
                ref_code,
                brand = grdr_strings::BRAND_SHORT_NAME
            ),
        )
    } else if let Some(card) = selected_session.and_then(|s| s.block_card.as_ref()) {
        (
            card.rule_id.clone(),
            card.pack_id.clone(),
            card.target_quoted.clone(),
            card.reason.clone(),
            card.agent_told.clone(),
        )
    } else {
        (
            "unknown".to_owned(),
            "local".to_owned(),
            ref_code.to_owned(),
            "No local receipt matches this reference.".to_owned(),
            format!("No local receipt stored for reference {ref_code}."),
        )
    };

    let body = col()
        .w_full()
        .padding(space::md())
        .gap(space::sm())
        .child(
            row()
                .w_full()
                .center_y()
                .gap(space::sm())
                .child(icon(&icons::KEY, 16.0).color(t.c.allow))
                .child(
                    text("Why this happened")
                        .font(t.body_strong)
                        .color(t.c.ink_primary),
                )
                .child(spacer())
                .child(status_pill_with_icon(
                    "Signed receipt",
                    Some(&icons::KEY),
                    t.c.allow_bg,
                    t.c.allow,
                    t,
                )),
        )
        .child(
            row()
                .gap(space::sm())
                .center_y()
                .child(
                    text(format!("Receipt {ref_code}"))
                        .font(t.mono)
                        .color(t.c.ink_secondary),
                )
                .child(text("·").font(t.caption).color(t.c.ink_muted))
                .child(entity_link(
                    "why-panel-rule",
                    &icons::SHIELD_CHECK,
                    &rule_id,
                    t,
                    |s| s.dispatch(Intent::Navigate(Screen::Rules)),
                ))
                .child(text("·").font(t.caption).color(t.c.ink_muted))
                .child(
                    text(format!(
                        "Pack {}",
                        grdr_ui_model::pack_display_name(&pack_id)
                    ))
                    .font(t.caption)
                    .color(t.c.ink_muted),
                ),
        )
        .child(row().child(quoted_chip(&target_q, ChipSurface::OnCanvas, t)))
        .child(
            text(reason_text)
                .font(t.body)
                .color(t.c.ink_primary)
                .wrap()
                .w_full(),
        )
        .child(
            col()
                .w_full()
                .gap(space::xs())
                .child(
                    text("What the agent was told")
                        .font(t.caption)
                        .color(t.c.ink_secondary),
                )
                .child(quoted_box(&agent_told, ChipSurface::OnCanvas, t)),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .gap(space::sm())
                .child(
                    text("Signed local record")
                        .font(t.caption)
                        .color(t.c.ink_muted),
                )
                .child(spacer())
                .child(secondary_button(
                    "why-panel-close-btn",
                    "Close Why",
                    t,
                    |s| {
                        s.dispatch(Intent::DismissWhyCard);
                    },
                )),
        );

    elevated_card("act-why-card", 12.0, t, body).w_full()
}
