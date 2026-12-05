// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::MessageKey;
use grdr_ui_model::pack_display_name;
use grdr_ui_model::{Intent, RulePreset};
use rune::{El, Tx, col, icon, row, spacer, text};
use rune_kit::{SegmentedControl, State};

use crate::icons;
use crate::kit::{
    ChipSurface, DesktopApp, ledger_header, mode_pill, mode_segmented, primary_button, quoted_box,
    secondary_button,
};
use crate::theme::{StudioTheme, icon_size, radius, space};
use crate::viz::attention_card;
use crate::words::{tr, tr_with};

#[must_use]
pub fn render(app: &DesktopApp, t: &StudioTheme) -> El {
    let vm = &app.vm.rules;
    let read_only = app.vm.agent_caller;
    let reported = vm.reported();
    let preset_idx = match vm.preset {
        Some(RulePreset::Recommended) => Some(0),
        Some(RulePreset::Stricter) => Some(1),
        Some(RulePreset::WatchOnly) => Some(2),
        None => None,
    };

    let preset_names = [
        tr(MessageKey::UiPresetRecommended),
        tr(MessageKey::UiPresetStricter),
        tr(MessageKey::UiPresetWatchOnly),
    ];
    let preset_refs: Vec<&str> = preset_names.iter().map(String::as_str).collect();
    let mut preset_builder = SegmentedControl::new(&preset_refs, preset_idx)
        .label(tr(MessageKey::DesktopRulesPresetLabel))
        .fit();
    if read_only || !reported {
        for idx in 0..3 {
            preset_builder = preset_builder.segment_state(idx, State::Disabled);
        }
    }
    let preset_ctrl = preset_builder
        .on_pick(|s: &mut DesktopApp, idx: usize, _: &mut Tx| {
            let p = match idx {
                0 => RulePreset::Recommended,
                1 => RulePreset::Stricter,
                _ => RulePreset::WatchOnly,
            };
            s.dispatch(Intent::SelectRulePreset(p));
        })
        .build(&t.kit);

    let mut rules_col = col().w_full().gap(space::xs());
    if !reported {
        rules_col = rules_col.child(ledger_header(
            &tr(MessageKey::NavRules),
            &tr(MessageKey::CommonStateNotReported),
            t,
        ));
    }

    if !reported {
        let reason = if matches!(
            vm.view_state,
            grdr_ui_model::ViewState::Unreachable | grdr_ui_model::ViewState::Loading
        ) {
            tr(MessageKey::DesktopRulesUnreachable)
        } else {
            tr(MessageKey::DesktopRulesNotReportedReason)
        };
        rules_col = rules_col
            .child(
                text(reason)
                    .font(t.body)
                    .color(t.c.ink_secondary)
                    .wrap()
                    .w_full(),
            )
            .child(secondary_button(
                "rules-run-diagnostics",
                &tr(MessageKey::DesktopActionRunDiagnostics),
                t,
                |s| s.dispatch(Intent::TriggerDiagnostics),
            ));
    }

    let mut pack_order: Vec<&str> = Vec::new();
    for rule in &vm.rules {
        if !pack_order.contains(&rule.pack_id.as_str()) {
            pack_order.push(rule.pack_id.as_str());
        }
    }
    for pack_id in pack_order {
        let in_pack: Vec<&grdr_ui_model::RuleRowVm> = vm
            .rules
            .iter()
            .filter(|rule| rule.pack_id == pack_id)
            .collect();
        let count_label = if in_pack.len() == 1 {
            tr(MessageKey::DesktopRulesCountOne)
        } else {
            tr_with(
                MessageKey::DesktopRulesCountMany,
                &[("count", &in_pack.len().to_string())],
            )
        };
        rules_col = rules_col.child(ledger_header(&pack_display_name(pack_id), &count_label, t));
        for rule in in_pack {
            let title_row = row()
                .gap(space::sm())
                .center_y()
                .child(mode_pill(rule.mode, t))
                .child(text(&rule.title).font(t.body_strong).color(t.c.ink_primary));

            let mut mode_col = col().items_end().gap(space::xs()).child(mode_segmented(
                rule.id.clone(),
                rule.mode,
                rule.floor_mode,
                rule.locked,
                read_only,
                t,
            ));
            if rule.locked {
                mode_col = mode_col.child(
                    row()
                        .gap(space::xs())
                        .center_y()
                        .child(icon(&icons::LOCK, icon_size::sm()).color(t.c.ink_muted))
                        .child(
                            text(tr(MessageKey::DesktopRulesFloorLocked))
                                .font(t.caption)
                                .color(t.c.ink_muted),
                        ),
                );
            }

            let rule_row = col()
                .w_full()
                .pt(space::md())
                .pb(space::md())
                .gap(space::sm())
                .child(title_row)
                .child(
                    text(&rule.description)
                        .font(t.caption)
                        .color(t.c.ink_secondary)
                        .wrap()
                        .w_full(),
                )
                .child(quoted_box(&rule.target_pattern, ChipSurface::OnCanvas, t))
                .child(
                    row()
                        .w_full()
                        .gap(space::md())
                        .center_y()
                        .child(icon(&icons::SHIELD_CHECK, icon_size::sm()).color(t.c.ink_muted))
                        .child(
                            text(&rule.effective_note)
                                .font(t.caption)
                                .color(t.c.ink_muted)
                                .wrap(),
                        )
                        .child(spacer())
                        .child(mode_col),
                );

            if rule.locked {
                rules_col = rules_col.child(
                    col()
                        .key(rule.id.as_str())
                        .w_full()
                        .continuous_corners()
                        .radius(radius::lg())
                        .fill(t.c.recessed)
                        .border(1.0, t.c.border_subtle)
                        .child(rule_row.px(space::md())),
                );
            } else {
                rules_col = rules_col.child(rule_row.key(rule.id.as_str()));
            }
        }
    }

    let mut root = col()
        .key("screen-rules")
        .w_full()
        .gap(space::md())
        .child(
            text(tr(MessageKey::NavRules))
                .font(t.display_headline)
                .color(t.c.ink_primary),
        )
        .child(
            text(tr(MessageKey::DesktopRulesIntro))
                .font(t.body)
                .color(t.c.ink_secondary)
                .wrap()
                .w_full(),
        )
        .child(preset_ctrl);

    if let Some(ref prop) = app.vm.pending_widening
        && (vm.pending_widening_rule_id.is_some()
            || prop.target_id.starts_with("rule:")
            || prop.target_id == grdr_ui_model::WATCH_ONLY_PRESET_ID)
    {
        root = root.child(
            attention_card(
                "rules-widening-card",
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
                        "rules-widen-cancel",
                        &tr(MessageKey::DesktopActionKeepStricter),
                        t,
                        |s| {
                            s.dispatch(Intent::DismissWidening);
                        },
                    ))
                    .child(primary_button(
                        "rules-widen-confirm",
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

    root.child(rules_col)
}
