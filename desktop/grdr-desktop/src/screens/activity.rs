// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::MessageKey;
use grdr_ui_model::{Intent, RouteId, Screen};
use rune::{El, col, el, icon, row, spacer, text};

use crate::icons;
use crate::kit::{
    ChipSurface, DesktopApp, agent_glyph_from_list, count_text, device_label, entity_link,
    ledger_header, locked_button, os_glyph, primary_button, quoted_box, quoted_chip,
    secondary_button, status_pill, status_pill_with_icon,
};
use crate::theme::{StudioTheme, control, icon_size, radius, space};
use crate::viz::{attention_card, elevated_card};
use crate::words::{tr, tr_with};

#[must_use]
pub fn render(app: &DesktopApp, t: &StudioTheme) -> El {
    let vm = &app.vm.activity;
    let rows = vm.sessions.current_page();

    let agents = &app.vm.home.agents;
    let device_os = app.vm.home.device_os;

    let mut sessions_col = col().w_full().gap(space::sm()).child(ledger_header(
        &tr(MessageKey::DesktopActivityRecordedSessions),
        &count_text(MessageKey::DesktopKitHeaderCountActive, rows.len()),
        t,
    ));

    if rows.is_empty() {
        sessions_col = sessions_col.child(
            text(tr(MessageKey::DesktopActivityNoSessions))
                .font(t.body)
                .color(t.c.ink_secondary),
        );
    }

    for sess in &rows {
        let sess_id = sess.id.clone();
        let selected = vm.selected_session_id.as_deref() == Some(sess.id.as_str());
        let bg = if selected {
            t.c.accent_soft
        } else {
            t.c.canvas
        };
        let glyph = agent_glyph_from_list(&sess.agent_name, agents);
        let verdict_pill = if sess.blocked_count > 0 {
            status_pill_with_icon(
                &count_text(
                    MessageKey::DesktopActivityBlockedCount,
                    sess.blocked_count as usize,
                ),
                Some(&icons::BAN),
                t.c.block_bg,
                t.c.block,
                t,
            )
        } else {
            status_pill_with_icon(
                &count_text(
                    MessageKey::DesktopActivityAskedCount,
                    sess.ask_count as usize,
                ),
                Some(&icons::HAND),
                t.c.ask_bg,
                t.c.ask,
                t,
            )
        };

        sessions_col = sessions_col.child(
            row()
                .key(sess.id.as_str())
                .w_full()
                .pt(space::sm())
                .pb(space::sm())
                .px(space::md())
                .radius(radius::md())
                .fill(bg)
                .border(1.0, t.c.border_subtle)
                .center_y()
                .gap(space::md())
                .child(
                    el().size(control::tile(), control::tile())
                        .radius(radius::md())
                        .fill(t.c.recessed)
                        .center()
                        .child(icon(glyph, icon_size::md()).color(t.c.ink_primary)),
                )
                .child(
                    col()
                        .gap(space::xs())
                        .child(
                            text(&sess.agent_name)
                                .font(t.body_strong)
                                .color(t.c.ink_primary),
                        )
                        .child(
                            text(&sess.verdict_summary)
                                .font(t.caption)
                                .color(t.c.ink_secondary),
                        ),
                )
                .child(spacer())
                .child(verdict_pill)
                .on_press(move |s: &mut DesktopApp| {
                    s.dispatch(Intent::SelectSession(sess_id.clone()));
                }),
        );
    }

    let selected_session = rows
        .iter()
        .find(|sess| vm.selected_session_id.as_deref() == Some(sess.id.as_str()))
        .or_else(|| rows.first());

    let mut card_section = col().w_full().gap(space::sm());
    if let Some(ref_code) = &vm.inspected_receipt_ref {
        card_section = card_section
            .child(ledger_header(
                &tr(MessageKey::DesktopActivityWhyExplanation),
                ref_code,
                t,
            ))
            .child(super::why_card::render_why_panel(
                ref_code,
                vm,
                selected_session,
                t,
            ));
    } else if let Some(sess) = selected_session {
        if let Some(card) = &sess.block_card {
            let card_body = col()
                .w_full()
                .padding(space::md())
                .gap(space::sm())
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .gap(space::sm())
                        .child(icon(&icons::SHIELD_ALERT, icon_size::lg()).color(t.c.block))
                        .child(
                            text(&card.heading)
                                .font(t.body_strong)
                                .color(t.c.ink_primary),
                        )
                        .child(spacer())
                        .child(status_pill_with_icon(
                            &tr(MessageKey::DesktopActivitySignedReceipt),
                            Some(&icons::KEY),
                            t.c.allow_bg,
                            t.c.allow,
                            t,
                        )),
                )
                .child(
                    row()
                        .gap(space::xs())
                        .center_y()
                        .child(entity_link(
                            "act-card-agent",
                            agent_glyph_from_list(&sess.agent_name, agents),
                            &sess.agent_name,
                            t,
                            |s| s.dispatch(Intent::Navigate(Screen::Home)),
                        ))
                        .child(
                            text(tr(MessageKey::DesktopKitOn))
                                .font(t.caption)
                                .color(t.c.ink_muted),
                        )
                        .child(entity_link(
                            "act-card-device",
                            os_glyph(device_os),
                            &device_label(&sess.device_name, device_os),
                            t,
                            |s| s.dispatch(Intent::Navigate(Screen::Settings)),
                        ))
                        .child(text("·").font(t.caption).color(t.c.ink_muted))
                        .child(entity_link(
                            "act-card-rule",
                            &icons::SHIELD_CHECK,
                            &card.rule_id,
                            t,
                            |s| s.dispatch(Intent::Navigate(Screen::Rules)),
                        )),
                )
                .child(row().child(quoted_chip(&card.target_quoted, ChipSurface::OnRecessed, t)))
                .child(
                    text(&card.reason)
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
                            text(tr(MessageKey::DesktopActivityAgentTold))
                                .font(t.caption)
                                .color(t.c.ink_secondary),
                        )
                        .child(quoted_box(&card.agent_told, ChipSurface::OnCanvas, t)),
                )
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .gap(space::sm())
                        .child(
                            text(tr_with(
                                MessageKey::DesktopActivityComponentPack,
                                &[
                                    ("component", &card.component),
                                    ("pack", &grdr_ui_model::pack_display_name(&card.pack_id)),
                                ],
                            ))
                            .font(t.caption)
                            .color(t.c.ink_muted),
                        )
                        .child(spacer())
                        .child(if vm.inspected_receipt_ref.is_some() {
                            secondary_button(
                                "why-close-btn",
                                &tr(MessageKey::DesktopActionCloseWhy),
                                t,
                                |s| {
                                    s.dispatch(Intent::DismissWhyCard);
                                },
                            )
                        } else {
                            let card_ref = vm
                                .review_clusters
                                .iter()
                                .find(|c| c.rule_id == card.rule_id)
                                .map_or_else(|| sess.id.clone(), |c| c.receipt_ref.clone());
                            secondary_button(
                                "why-open-btn",
                                &tr(MessageKey::DesktopActionWhy),
                                t,
                                move |s| {
                                    s.dispatch(Intent::InspectReceipt {
                                        reference: card_ref.clone(),
                                    });
                                },
                            )
                        })
                        .child(primary_button(
                            "block-card-action",
                            &card.primary_action_label,
                            t,
                            |s| {
                                s.dispatch(Intent::OpenWebConsole {
                                    route: RouteId::ActivitySessions,
                                });
                            },
                        )),
                );

            let card_el = attention_card("act-block-card", radius::lg(), t, card_body).w_full();

            card_section = card_section
                .child(ledger_header(
                    &tr(MessageKey::DesktopActivityLatestBlocked),
                    "",
                    t,
                ))
                .child(card_el);
        } else {
            let detail_body = col()
                .w_full()
                .padding(space::md())
                .gap(space::sm())
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .gap(space::sm())
                        .child(icon(&icons::HAND, icon_size::lg()).color(t.c.ask))
                        .child(
                            text(tr_with(
                                MessageKey::DesktopActivitySessionActive,
                                &[("agent", &sess.agent_name)],
                            ))
                            .font(t.body_strong)
                            .color(t.c.ink_primary),
                        ),
                )
                .child(
                    row()
                        .gap(space::xs())
                        .center_y()
                        .child(entity_link(
                            "act-detail-agent",
                            agent_glyph_from_list(&sess.agent_name, agents),
                            &sess.agent_name,
                            t,
                            |s| s.dispatch(Intent::Navigate(Screen::Home)),
                        ))
                        .child(
                            text(tr(MessageKey::DesktopKitOn))
                                .font(t.caption)
                                .color(t.c.ink_muted),
                        )
                        .child(entity_link(
                            "act-detail-device",
                            os_glyph(device_os),
                            &device_label(&sess.device_name, device_os),
                            t,
                            |s| s.dispatch(Intent::Navigate(Screen::Settings)),
                        ))
                        .child(text("·").font(t.caption).color(t.c.ink_muted))
                        .child(
                            text(&sess.verdict_summary)
                                .font(t.caption)
                                .color(t.c.ink_secondary),
                        ),
                )
                .child(row().child(primary_button(
                    "session-detail-action",
                    &tr(MessageKey::DesktopActionInspectSessionWeb),
                    t,
                    |s| {
                        s.dispatch(Intent::OpenWebConsole {
                            route: RouteId::ActivitySessions,
                        });
                    },
                )));

            card_section = card_section
                .child(ledger_header(
                    &tr(MessageKey::DesktopActivitySessionDetails),
                    &sess.agent_name,
                    t,
                ))
                .child(elevated_card("act-detail-card", radius::lg(), t, detail_body).w_full());
        }
    }

    let open_clusters = vm.review_clusters.iter().filter(|c| !c.decided).count();
    let mut review_col = col().w_full().gap(space::sm()).child(ledger_header(
        &tr(MessageKey::DesktopActivityHeldBlocked),
        &count_text(MessageKey::DesktopKitHeaderCountOpen, open_clusters),
        t,
    ));
    if !vm.review_clusters.is_empty() {
        review_col = review_col.child(
            text(grdr_ui_model::say(
                app.vm.preferences.locale,
                grdr_strings::MessageKey::UiFailReviewUnavailable,
                &[],
            ))
            .font(t.caption)
            .color(t.c.ink_secondary),
        );
    }
    if vm.review_clusters.is_empty() {
        review_col = review_col.child(
            text(tr(MessageKey::DesktopActivityNoHeld))
                .font(t.body)
                .color(t.c.ink_secondary),
        );
    }
    for (idx, cluster) in vm.review_clusters.iter().enumerate() {
        let why_ref = cluster.receipt_ref.clone();
        let why_key = format!("cluster-why-btn-{idx}");
        let suppress_key = format!("cluster-suppress-btn-{idx}");
        let (pill_bg, pill_fg) = if cluster.verdict == grdr_ui_model::ClusterVerdict::Held {
            (t.c.ask_bg, t.c.ask)
        } else {
            (t.c.recessed, t.c.ink_secondary)
        };
        review_col = review_col.child(
            row()
                .w_full()
                .pt(space::sm())
                .pb(space::sm())
                .px(space::md())
                .radius(radius::md())
                .fill(t.c.canvas)
                .border(1.0, t.c.border_subtle)
                .center_y()
                .gap(space::sm())
                .child(status_pill(&cluster.bucket_label, pill_bg, pill_fg, t))
                .child(
                    col()
                        .grow(1.0)
                        .gap(space::xs())
                        .child(
                            text(&cluster.rule_title)
                                .font(t.body_strong)
                                .color(t.c.ink_primary),
                        )
                        .child(
                            row()
                                .gap(space::sm())
                                .center_y()
                                .child(quoted_chip(
                                    &cluster.target_preview,
                                    ChipSurface::OnCanvas,
                                    t,
                                ))
                                .child(
                                    text(if cluster.occurrence_count == 1 {
                                        tr(MessageKey::DesktopActivityHitOne)
                                    } else {
                                        tr_with(
                                            MessageKey::DesktopActivityHitMany,
                                            &[("count", &cluster.occurrence_count.to_string())],
                                        )
                                    })
                                    .font(t.caption)
                                    .color(t.c.ink_secondary),
                                ),
                        ),
                )
                .child(secondary_button(
                    &why_key,
                    &tr(MessageKey::DesktopActionWhy),
                    t,
                    move |s| {
                        s.dispatch(Intent::InspectReceipt {
                            reference: why_ref.clone(),
                        });
                    },
                ))
                .child(if cluster.decided {
                    status_pill(
                        &tr(MessageKey::DesktopActivityTriaged),
                        t.c.allow_bg,
                        t.c.allow,
                        t,
                    )
                } else {
                    locked_button(&suppress_key, &tr(MessageKey::DesktopActionSuppress), t)
                }),
        );
    }

    col()
        .key("screen-activity")
        .w_full()
        .gap(space::md())
        .child(
            text(tr(MessageKey::NavActivity))
                .font(t.display_headline)
                .color(t.c.ink_primary),
        )
        .child(
            text(tr(MessageKey::DesktopActivityTitleBlurb))
                .font(t.body)
                .color(t.c.ink_secondary),
        )
        .child(sessions_col)
        .child(card_section)
        .child(review_col)
}
