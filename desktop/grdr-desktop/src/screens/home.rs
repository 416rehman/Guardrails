// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ui_model::{ControlMode, Intent, Screen, ViewState};
use rune::{El, col, el, icon, row, spacer, text};

use crate::icons;
use crate::kit::{
    ChipSurface, DesktopApp, agent_glyph, agent_glyph_from_list, assurance_pill, entity_link,
    ledger_header, metric_strip, os_glyph, primary_button, quoted_chip, secondary_button,
    status_pill, status_pill_with_icon,
};
use crate::theme::StudioTheme;
use crate::viz::{attention_card, coverage_visual, velocity_sparkline};

#[must_use]
pub fn render(app: &DesktopApp, t: &StudioTheme) -> El {
    let vm = &app.vm.home;
    let boundary_count = vm
        .agents
        .iter()
        .filter(|a| a.control_mode == ControlMode::Boundary)
        .count();
    let total_agents = vm.agents.len();
    let pending_str = vm.pending_approvals.len().to_string();
    let agents_str = total_agents.to_string();
    let rules_str = app.vm.rules.rules.len().to_string();

    let headline = if !vm.pending_approvals.is_empty() {
        format!(
            "{} action waiting for your decision",
            vm.pending_approvals.len()
        )
    } else if matches!(
        vm.view_state,
        ViewState::Unreachable | ViewState::Unavailable | ViewState::Error
    ) {
        "Guardrails daemon offline".to_owned()
    } else if matches!(vm.view_state, ViewState::Loading) {
        "Connecting to local daemon".to_owned()
    } else if total_agents == 0 {
        "No coding agents detected yet".to_owned()
    } else if boundary_count == total_agents {
        "All coding agents protected".to_owned()
    } else {
        "All active agent calls look good".to_owned()
    };

    let cta = if let Some(first_apr) = vm.pending_approvals.first() {
        let req_id = first_apr.id.clone();
        primary_button("hero-review-btn", "Review waiting action", t, move |s| {
            s.dispatch(Intent::OpenApproval {
                request_id: req_id.clone(),
            });
        })
    } else {
        primary_button("hero-review-btn", "Inspect rules", t, |s| {
            s.dispatch(Intent::Navigate(Screen::Rules));
        })
    };

    let hero_copy = col()
        .grow(1.0)
        .gap(12.0)
        .child(
            text(headline)
                .font(t.display_headline)
                .color(t.c.ink_primary),
        )
        .child(
            text(&vm.summary_line)
                .font(t.body)
                .color(t.c.ink_secondary)
                .wrap()
                .w_full(),
        )
        .child(row().pt(6.0).gap(12.0).child(cta));

    let offline = matches!(
        vm.view_state,
        grdr_ui_model::ViewState::Loading
            | grdr_ui_model::ViewState::Unreachable
            | grdr_ui_model::ViewState::Unavailable
            | grdr_ui_model::ViewState::Error
    );
    let calls_str = if offline {
        "\u{2014}".to_owned()
    } else {
        vm.calls_total.to_string()
    };
    let pending_display = if offline {
        "\u{2014}".to_owned()
    } else {
        pending_str.clone()
    };
    let pending_note = if offline {
        "Daemon offline"
    } else {
        "Native OS prompt"
    };
    let rules_display = if offline {
        "\u{2014}".to_owned()
    } else {
        rules_str
    };
    let rules_note = if offline {
        "Daemon offline"
    } else {
        "Compiled locally"
    };
    let velocity_rows: Vec<(&str, u32, u32, u32)> = vm
        .velocity_days
        .iter()
        .map(|d| (d.day_label.as_str(), d.allowed, d.asked, d.blocked))
        .collect();

    let hero = col()
        .w_full()
        .gap(12.0)
        .child(
            row()
                .w_full()
                .gap(24.0)
                .center_y()
                .child(hero_copy)
                .child(coverage_visual(
                    vm.boundary_pct,
                    boundary_count,
                    total_agents,
                    !offline,
                    t,
                )),
        )
        .child(metric_strip(
            &[
                (&agents_str, "Agents on device", "Local discovery"),
                (&pending_display, "Waiting approvals", pending_note),
                (&rules_display, "Policy rules", rules_note),
                (&calls_str, "Recorded calls", &vm.calls_summary),
            ],
            t,
        ))
        .child(velocity_sparkline(&velocity_rows, !offline, t));

    let mut approvals_col = col().w_full().gap(10.0).child(ledger_header(
        "Waiting on you",
        &format!("{} open", vm.pending_approvals.len()),
        t,
    ));

    if vm.pending_approvals.is_empty() {
        let empty_copy = if offline {
            "Live call compliance cannot be checked while the daemon is offline."
        } else {
            "All active agent calls comply with current local rules."
        };
        approvals_col = approvals_col.child(text(empty_copy).font(t.body).color(t.c.ink_secondary));
    } else {
        for (idx, apr) in vm.pending_approvals.iter().enumerate() {
            let req_id = apr.id.clone();
            let why_ref = apr.id.clone();
            let agent_key = format!("home-apr-agent-{idx}");
            let device_key = format!("home-apr-device-{idx}");
            let why_key = format!("home-why-btn-{idx}");
            let review_key = format!("review-apr-{idx}");
            let card_row = row()
                .w_full()
                .padding(14.0)
                .center_y()
                .gap(16.0)
                .child(
                    col()
                        .grow(1.0)
                        .gap(6.0)
                        .child(
                            row()
                                .gap(8.0)
                                .center_y()
                                .child(status_pill_with_icon(
                                    "ASK",
                                    Some(&icons::HAND),
                                    t.c.ask_bg,
                                    t.c.ask,
                                    t,
                                ))
                                .child(
                                    text(&apr.rule_title)
                                        .font(t.body_strong)
                                        .color(t.c.ink_primary),
                                ),
                        )
                        .child(
                            row()
                                .gap(5.0)
                                .center_y()
                                .child(entity_link(
                                    &agent_key,
                                    agent_glyph_from_list(&apr.agent_name, &vm.agents),
                                    &apr.agent_name,
                                    t,
                                    |s| s.dispatch(Intent::Navigate(Screen::MyActivity)),
                                ))
                                .child(text("on").font(t.caption).color(t.c.ink_muted))
                                .child(entity_link(
                                    &device_key,
                                    os_glyph(vm.device_os),
                                    &format!("{} ({})", apr.device_name, vm.device_os.label()),
                                    t,
                                    |s| s.dispatch(Intent::Navigate(Screen::Settings)),
                                ))
                                .child(
                                    text(format!("· {}", apr.approver_label))
                                        .font(t.caption)
                                        .color(t.c.ink_secondary),
                                ),
                        )
                        .child(row().child(quoted_chip(
                            &apr.target_quoted,
                            ChipSurface::OnRecessed,
                            t,
                        ))),
                )
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(secondary_button(&why_key, "Why?", t, move |s| {
                            s.dispatch(Intent::InspectReceipt {
                                reference: why_ref.clone(),
                            });
                            s.dispatch(Intent::Navigate(Screen::MyActivity));
                        }))
                        .child(primary_button(&review_key, "Review", t, move |s| {
                            s.dispatch(Intent::OpenApproval {
                                request_id: req_id.clone(),
                            });
                        })),
                );

            approvals_col =
                approvals_col.child(attention_card(apr.id.as_str(), 12.0, t, card_row).w_full());
        }
    }

    let mut agents_col = col().grow(1.0).gap(6.0).child(ledger_header(
        "Agents on this device",
        &format!("{} detected", vm.agents.len()),
        t,
    ));
    if vm.agents.is_empty() {
        agents_col = agents_col.child(
            text("No coding agents detected on this endpoint yet.")
                .font(t.body)
                .color(t.c.ink_secondary),
        );
    }
    for (idx, agent) in vm.agents.iter().enumerate() {
        let is_boundary = agent.control_mode == ControlMode::Boundary;
        let glyph = agent_glyph(&agent.icon_key);
        let link_key = format!("home-agent-link-{idx}");
        agents_col = agents_col.child(
            row()
                .w_full()
                .pt(4.0)
                .pb(4.0)
                .center_y()
                .gap(10.0)
                .child(
                    col()
                        .gap(3.0)
                        .child(entity_link(&link_key, glyph, &agent.name, t, |s| {
                            s.dispatch(Intent::Navigate(Screen::MyActivity))
                        }))
                        .child(
                            text(&agent.hook_health)
                                .font(t.caption)
                                .color(t.c.ink_secondary),
                        ),
                )
                .child(spacer())
                .child(assurance_pill(&agent.assurance_level, is_boundary, t)),
        );
    }

    let mut signals_col = col().grow(1.0).gap(6.0).child(ledger_header(
        "Status checks",
        &format!("{} active", vm.tiles.len()),
        t,
    ));
    for (idx, tile) in vm.tiles.iter().enumerate() {
        let target_screen = tile.target_screen;
        let tile_glyph = if tile.id == "tile-rules" || idx == 2 {
            &icons::SHIELD
        } else if idx == 0 {
            &icons::SHIELD_ALERT
        } else {
            &icons::ACTIVITY
        };
        let tile_color = if tile.id == "tile-rules" || idx == 2 {
            t.c.allow
        } else if idx == 0 {
            t.c.ask
        } else {
            t.c.accent
        };
        let icon_well = el()
            .size(28.0, 28.0)
            .radius(6.0)
            .fill(t.c.recessed)
            .border(1.0, t.c.border_subtle)
            .center()
            .child(icon(tile_glyph, 14.0).color(tile_color));
        signals_col = signals_col.child(
            row()
                .key(tile.id.as_str())
                .w_full()
                .pt(4.0)
                .pb(4.0)
                .center_y()
                .gap(10.0)
                .on_press(move |s: &mut DesktopApp| {
                    s.dispatch(Intent::Navigate(target_screen));
                })
                .child(icon_well)
                .child(
                    col()
                        .grow(1.0)
                        .gap(2.0)
                        .child(
                            text(&tile.headline)
                                .font(t.body_strong)
                                .color(t.c.ink_primary),
                        )
                        .child(
                            text(&tile.comparison)
                                .font(t.caption)
                                .color(t.c.ink_secondary),
                        ),
                )
                .child(status_pill(&tile.metric, t.c.recessed, t.c.ink_primary, t)),
        );
    }

    col()
        .key("screen-home")
        .w_full()
        .gap(13.0)
        .child(hero)
        .child(approvals_col)
        .child(
            row()
                .w_full()
                .gap(28.0)
                .items_stretch()
                .child(agents_col)
                .child(signals_col),
        )
}
