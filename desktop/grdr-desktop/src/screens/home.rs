// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::MessageKey;
use grdr_ui_model::{AgentScanState, ControlMode, Intent, Screen, ViewState, say};
use rune::{El, col, el, icon, row, spacer, text};

use crate::kit::{
    ChipSurface, DesktopApp, agent_glyph, agent_glyph_from_list, assurance_pill, count_text,
    device_label, entity_link, ledger_header, meaning_glyph, metric_strip, os_glyph,
    primary_button, quoted_box, quoted_chip, secondary_button, status_pill, status_pill_with_icon,
};
use crate::theme::{StudioTheme, control, icon_size, radius, space};
use crate::viz::{CoverageView, attention_card, coverage_visual, velocity_sparkline};
use crate::words::tr;

#[must_use]
pub fn render(app: &DesktopApp, t: &StudioTheme, compact: bool) -> El {
    let vm = &app.vm.home;
    let locale = app.vm.preferences.locale;
    let scanning = vm.agent_scan == AgentScanState::Scanning;
    let boundary_count = vm
        .agents
        .iter()
        .filter(|a| a.control_mode == ControlMode::Boundary)
        .count();
    let total_agents = vm.agents.len();
    let pending_str = vm.pending_approvals.len().to_string();
    let agents_str = if scanning {
        "\u{2014}".to_owned()
    } else {
        total_agents.to_string()
    };
    let rules_reported = app.vm.rules.reported();
    let rules_str = app.vm.rules.rules.len().to_string();

    let headline = if !vm.pending_approvals.is_empty() {
        say(
            locale,
            MessageKey::HomeHeadlinePending,
            &[("count", &vm.pending_approvals.len().to_string())],
        )
    } else if matches!(
        vm.view_state,
        ViewState::Unreachable | ViewState::Unavailable | ViewState::Error
    ) {
        tr(MessageKey::DesktopHomeOfflineHeadline)
    } else if matches!(vm.view_state, ViewState::Loading) {
        tr(MessageKey::DesktopHomeConnectingHeadline)
    } else if let Some(key) = app.vm.limited_protection_headline() {
        say(locale, key, &[])
    } else if scanning {
        say(locale, MessageKey::HomeHeadlineScanning, &[])
    } else if total_agents == 0 {
        tr(MessageKey::DesktopHomeNoAgentsHeadline)
    } else if boundary_count == total_agents {
        tr(MessageKey::DesktopHomeAllProtectedHeadline)
    } else if vm.calls_total == 0 {
        say(locale, MessageKey::HomeHeadlineNoCalls, &[])
    } else {
        say(
            locale,
            MessageKey::HomeHeadlineCalls,
            &[("count", &vm.calls_total.to_string())],
        )
    };

    let cta = if let Some(first_apr) = vm.pending_approvals.first() {
        let req_id = first_apr.id.clone();
        primary_button(
            "hero-review-btn",
            &tr(MessageKey::DesktopActionReviewWaiting),
            t,
            move |s| {
                s.dispatch(Intent::OpenApproval {
                    request_id: req_id.clone(),
                });
            },
        )
    } else {
        primary_button(
            "hero-review-btn",
            &tr(MessageKey::DesktopActionInspectRules),
            t,
            |s| {
                s.dispatch(Intent::Navigate(Screen::Rules));
            },
        )
    };

    let hero_copy = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(space::md())
        .child(
            text(headline)
                .font(t.display_headline)
                .color(t.c.ink_primary)
                .wrap(),
        )
        .child(
            text(&vm.summary_line)
                .font(t.body)
                .color(t.c.ink_secondary)
                .wrap()
                .w_full(),
        )
        .child(row().pt(space::sm()).gap(space::md()).child(cta));

    let offline = matches!(
        vm.view_state,
        grdr_ui_model::ViewState::Loading
            | grdr_ui_model::ViewState::Unreachable
            | grdr_ui_model::ViewState::Unavailable
            | grdr_ui_model::ViewState::Error
    );
    let coverage_view = if offline {
        CoverageView::Unavailable
    } else if scanning {
        CoverageView::Checking
    } else if vm.boundary_pct == 0 && !vm.agents.is_empty() {
        CoverageView::Unverified
    } else {
        CoverageView::Live
    };
    let sensors_reduced = vm.view_state == grdr_ui_model::ViewState::Degraded;
    let calls_str = if offline || sensors_reduced {
        "\u{2014}".to_owned()
    } else {
        vm.calls_total.to_string()
    };
    let calls_note = if sensors_reduced {
        say(locale, MessageKey::UiCallsSensorsReduced, &[])
    } else {
        vm.calls_summary.clone()
    };
    let pending_display = if offline {
        "\u{2014}".to_owned()
    } else {
        pending_str.clone()
    };
    let pending_note = tr(if offline {
        MessageKey::DesktopHomeNoteOffline
    } else {
        MessageKey::DesktopHomeNoteNativePrompt
    });
    let rules_display = if offline || !rules_reported {
        "\u{2014}".to_owned()
    } else {
        rules_str
    };
    let rules_note = tr(if offline {
        MessageKey::DesktopHomeNoteOffline
    } else if !rules_reported {
        MessageKey::CommonStateNotReported
    } else {
        MessageKey::DesktopHomeNoteCompiledLocally
    });
    let velocity_rows: Vec<(&str, u32, u32, u32)> = vm
        .velocity_days
        .iter()
        .map(|d| {
            if sensors_reduced {
                (d.day_label.as_str(), 0, 0, 0)
            } else {
                (d.day_label.as_str(), d.allowed, d.asked, d.blocked)
            }
        })
        .collect();

    let coverage = coverage_visual(
        vm.boundary_pct,
        boundary_count,
        total_agents,
        coverage_view,
        t,
    );
    let (agents_label, discovery_note) = (
        tr(MessageKey::DesktopHomeMetricAgents),
        tr(MessageKey::DesktopHomeNoteLocalDiscovery),
    );
    let (waiting_label, rules_label, actions_label) = (
        tr(MessageKey::DesktopHomeMetricWaiting),
        tr(MessageKey::DesktopHomeMetricRules),
        tr(MessageKey::DesktopHomeMetricActions),
    );
    let metrics: &[(&str, &str, &str)] = &[
        (&agents_str, &agents_label, &discovery_note),
        (&pending_display, &waiting_label, &pending_note),
        (&rules_display, &rules_label, &rules_note),
        (&calls_str, &actions_label, &calls_note),
    ];
    let metrics = if compact {
        col()
            .w_full()
            .children(metrics.chunks(2).map(|pair| metric_strip(pair, t)))
    } else {
        metric_strip(metrics, t)
    };
    let velocity = velocity_sparkline(&velocity_rows, !offline && !sensors_reduced, t);

    let mut approvals_col = col().w_full().gap(space::sm()).child(ledger_header(
        &tr(MessageKey::DesktopHomeWaitingHeader),
        &count_text(
            MessageKey::DesktopKitHeaderCountOpen,
            vm.pending_approvals.len(),
        ),
        t,
    ));

    if vm.pending_approvals.is_empty() {
        let empty_copy = if offline {
            tr(MessageKey::DesktopHomeWaitingOffline)
        } else {
            say(locale, MessageKey::HomeWaitingNone, &[])
        };
        approvals_col = approvals_col.child(
            text(empty_copy)
                .font(t.body)
                .color(t.c.ink_secondary)
                .wrap(),
        );
    } else {
        for (idx, apr) in vm.pending_approvals.iter().enumerate() {
            let req_id = apr.id.clone();
            let why_ref = apr.receipt_id.clone();
            let agent_key = format!("home-apr-agent-{idx}");
            let device_key = format!("home-apr-device-{idx}");
            let why_key = format!("home-why-btn-{idx}");
            let review_key = format!("review-apr-{idx}");
            let rule_title = text(&apr.rule_title)
                .font(t.body_strong)
                .color(t.c.ink_primary)
                .wrap_anywhere();
            let heading = if compact {
                col().items_start()
            } else {
                row().center_y()
            }
            .w_full()
            .gap(space::sm())
            .child(status_pill_with_icon(
                &grdr_ui_model::mode_label(locale, grdr_ui_model::ModeLevel::Ask),
                Some(meaning_glyph("mode.ask")),
                t.c.ask_bg,
                t.c.ask,
                t,
            ))
            .children(
                (apr.requested_by == grdr_model::RequesterContainment::Contained).then(|| {
                    status_pill_with_icon(
                        &say(locale, MessageKey::CommonApprovalSandboxedLabel, &[]),
                        Some(meaning_glyph("status.box")),
                        t.c.ask_bg,
                        t.c.ask,
                        t,
                    )
                }),
            )
            .child(if compact {
                rule_title.w_full()
            } else {
                rule_title.grow(1.0).min_w(0.0)
            });
            let target = if compact {
                quoted_box(&apr.target_quoted, ChipSurface::OnRecessed, t)
            } else {
                row().child(quoted_chip(&apr.target_quoted, ChipSurface::OnRecessed, t))
            };
            let card = if compact { col() } else { row().center_y() }
                .w_full()
                .padding(space::md())
                .gap(space::md())
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::sm())
                        .child(heading)
                        .child(
                            row()
                                .flex_wrap()
                                .gap(space::xs())
                                .center_y()
                                .child(entity_link(
                                    &agent_key,
                                    agent_glyph_from_list(&apr.agent_name, &vm.agents),
                                    &apr.agent_name,
                                    t,
                                    |s| s.dispatch(Intent::Navigate(Screen::MyActivity)),
                                ))
                                .children((!compact).then(|| {
                                    text(tr(MessageKey::DesktopKitOn))
                                        .font(t.caption)
                                        .color(t.c.ink_muted)
                                }))
                                .child(entity_link(
                                    &device_key,
                                    os_glyph(vm.device_os),
                                    &device_label(&apr.device_name, vm.device_os),
                                    t,
                                    |s| s.dispatch(Intent::Navigate(Screen::Settings)),
                                )),
                        )
                        .child(target)
                        .child(
                            text(apr.expires_at.map_or_else(
                                || apr.required_grade.clone(),
                                |expiry| {
                                    format!(
                                        "{}. {}.",
                                        apr.required_grade,
                                        grdr_ui_model::approval_expiry_label(locale, expiry)
                                    )
                                },
                            ))
                            .font(t.caption)
                            .color(t.c.ink_secondary)
                            .wrap(),
                        ),
                )
                .child(
                    row()
                        .gap(space::sm())
                        .flex_wrap()
                        .center_y()
                        .child(secondary_button(
                            &why_key,
                            &tr(MessageKey::DesktopActionWhy),
                            t,
                            move |s| {
                                s.dispatch(Intent::InspectReceipt {
                                    reference: why_ref.clone(),
                                });
                                s.dispatch(Intent::Navigate(Screen::MyActivity));
                            },
                        ))
                        .child(primary_button(
                            &review_key,
                            &tr(MessageKey::DesktopActionReview),
                            t,
                            move |s| {
                                s.dispatch(Intent::OpenApproval {
                                    request_id: req_id.clone(),
                                });
                            },
                        )),
                );

            approvals_col =
                approvals_col.child(attention_card(apr.id.as_str(), 12.0, t, card).w_full());
        }
    }

    let mut agents_col = col().grow(1.0).gap(space::sm()).child(ledger_header(
        &tr(MessageKey::DesktopHomeAgentsHeader),
        &if scanning {
            "\u{2014}".to_owned()
        } else {
            count_text(MessageKey::DesktopKitHeaderCountDetected, vm.agents.len())
        },
        t,
    ));
    if vm.agents.is_empty() {
        let empty_text = if scanning {
            say(locale, MessageKey::HomeAgentsScanning, &[])
        } else {
            tr(MessageKey::DesktopHomeAgentsNone)
        };
        agents_col = agents_col.child(
            text(empty_text)
                .font(t.body)
                .color(t.c.ink_secondary)
                .wrap(),
        );
    }
    for (idx, agent) in vm.agents.iter().enumerate() {
        let is_boundary = agent.control_mode == ControlMode::Boundary;
        let glyph = agent_glyph(&agent.icon_key);
        let link_key = format!("home-agent-link-{idx}");
        agents_col = agents_col.child(
            row()
                .w_full()
                .flex_wrap()
                .pt(space::xs())
                .pb(space::xs())
                .center_y()
                .gap(space::sm())
                .child(
                    col()
                        .gap(space::xs())
                        .child(entity_link(&link_key, glyph, &agent.name, t, |s| {
                            s.dispatch(Intent::Navigate(Screen::MyActivity))
                        }))
                        .child(
                            text(&agent.hook_health)
                                .font(t.caption)
                                .color(t.c.ink_secondary)
                                .wrap(),
                        ),
                )
                .child(spacer())
                .child(assurance_pill(&agent.assurance_level, is_boundary, t)),
        );
    }

    let mut signals_col = col().grow(1.0).gap(space::sm()).child(ledger_header(
        &tr(MessageKey::DesktopHomeChecksHeader),
        "",
        t,
    ));
    for tile in &vm.tiles {
        let target_screen = tile.target_screen;
        let tile_glyph = meaning_glyph(&tile.icon_key);
        let tile_color = t.c.accent;
        let icon_well = el()
            .size(control::tile(), control::tile())
            .radius(radius::md())
            .fill(t.c.recessed)
            .border(1.0, t.c.border_subtle)
            .center()
            .child(icon(tile_glyph, icon_size::md()).color(tile_color));
        signals_col = signals_col.child(
            row()
                .key(tile.id.as_str())
                .w_full()
                .pt(space::xs())
                .pb(space::xs())
                .center_y()
                .gap(space::sm())
                .on_press(move |s: &mut DesktopApp| {
                    s.dispatch(Intent::Navigate(target_screen));
                })
                .child(icon_well)
                .child(
                    col()
                        .grow(1.0)
                        .gap(space::xs())
                        .child(
                            text(&tile.headline)
                                .font(t.body_strong)
                                .color(t.c.ink_primary)
                                .wrap(),
                        )
                        .child(
                            text(&tile.comparison)
                                .font(t.caption)
                                .color(t.c.ink_secondary)
                                .wrap(),
                        ),
                )
                .child(status_pill(&tile.metric, t.c.recessed, t.c.ink_primary, t)),
        );
    }

    let home = col().key("screen-home").w_full().gap(space::md());
    if compact {
        home.children([
            hero_copy,
            approvals_col,
            coverage,
            metrics,
            velocity,
            agents_col,
            signals_col,
        ])
    } else {
        let hero = row()
            .w_full()
            .gap(space::lg())
            .center_y()
            .child(hero_copy)
            .child(coverage);
        let status = row()
            .w_full()
            .gap(space::lg())
            .items_stretch()
            .child(agents_col)
            .child(signals_col);
        home.children([hero, metrics, velocity, approvals_col, status])
    }
}
