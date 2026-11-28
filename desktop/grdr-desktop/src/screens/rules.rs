// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ui_model::{Intent, RulePreset};
use rune::{El, Tx, col, icon, row, text};
use rune_kit::SegmentedControl;

use crate::icons;
use crate::kit::{
    ChipSurface, DesktopApp, ledger_header, mode_pill, mode_segmented, primary_button, quoted_chip,
    secondary_button,
};
use crate::theme::StudioTheme;
use crate::viz::attention_card;

#[must_use]
pub fn render(app: &DesktopApp, t: &StudioTheme) -> El {
    let vm = &app.vm.rules;
    let preset_idx = match vm.preset {
        RulePreset::Recommended => Some(0),
        RulePreset::Stricter => Some(1),
        RulePreset::WatchOnly => Some(2),
    };

    let preset_ctrl = SegmentedControl::new(&["Recommended", "Stricter", "Watch only"], preset_idx)
        .label("Policy preset")
        .fit()
        .on_pick(|s: &mut DesktopApp, idx: usize, _: &mut Tx| {
            let p = match idx {
                0 => RulePreset::Recommended,
                1 => RulePreset::Stricter,
                _ => RulePreset::WatchOnly,
            };
            s.dispatch(Intent::SelectRulePreset(p));
        })
        .build(&t.kit);

    let count_label = if vm.rules.len() == 1 {
        "1 rule".to_owned()
    } else {
        format!("{} rules", vm.rules.len())
    };
    let mut rules_col =
        col()
            .w_full()
            .gap(4.0)
            .child(ledger_header("Essentials pack", &count_label, t));

    if vm.rules.is_empty() {
        rules_col = rules_col.child(
            text("No local policy rules loaded while the daemon is unreachable.")
                .font(t.body)
                .color(t.c.ink_secondary),
        );
    }

    for rule in &vm.rules {
        let title_row = row()
            .gap(8.0)
            .center_y()
            .child(mode_pill(rule.mode, t))
            .child(text(&rule.title).font(t.body_strong).color(t.c.ink_primary));

        let rule_row = row()
            .w_full()
            .pt(12.0)
            .pb(12.0)
            .center_y()
            .gap(16.0)
            .child(
                col()
                    .grow(1.0)
                    .gap(4.0)
                    .child(title_row)
                    .child(
                        text(&rule.description)
                            .font(t.caption)
                            .color(t.c.ink_secondary)
                            .wrap()
                            .w_full(),
                    )
                    .child(
                        row()
                            .gap(8.0)
                            .center_y()
                            .child(quoted_chip(&rule.target_pattern, ChipSurface::OnCanvas, t))
                            .child(icon(&icons::SHIELD_CHECK, 12.0).color(t.c.ink_muted))
                            .child(
                                text(&rule.effective_note)
                                    .font(t.caption)
                                    .color(t.c.ink_muted),
                            ),
                    ),
            )
            .child({
                let mut mode_col = col().items_end().gap(4.0).child(mode_segmented(
                    rule.id.clone(),
                    rule.mode,
                    rule.floor_mode,
                    rule.locked,
                    t,
                ));
                if rule.locked {
                    mode_col = mode_col.child(
                        row()
                            .gap(4.0)
                            .center_y()
                            .child(icon(&icons::LOCK, 11.0).color(t.c.ink_muted))
                            .child(text("Floor locked").font(t.caption).color(t.c.ink_muted)),
                    );
                }
                mode_col
            });

        if rule.locked {
            rules_col = rules_col.child(
                col()
                    .key(rule.id.as_str())
                    .w_full()
                    .continuous_corners()
                    .radius(10.0)
                    .fill(t.c.recessed)
                    .border(1.0, t.c.border_subtle)
                    .child(rule_row.px(12.0)),
            );
        } else {
            rules_col = rules_col.child(rule_row.key(rule.id.as_str()));
        }
    }

    let mut root = col()
        .key("screen-rules")
        .w_full()
        .gap(24.0)
        .child(text("Rules").font(t.display_headline).color(t.c.ink_primary))
        .child(
            text("Tightening a rule applies locally right away. Relaxing a rule opens a native confirmation prompt.")
                .font(t.body)
                .color(t.c.ink_secondary)
                .wrap()
                .w_full(),
        )
        .child(preset_ctrl);

    if let Some(ref prop) = app.vm.pending_widening
        && (vm.pending_widening_rule_id.is_some()
            || prop.target_id.starts_with("rule:")
            || prop.target_id == "preset.watch_only")
    {
        root = root.child(
            attention_card(
                "rules-widening-card",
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
                    .child(secondary_button(
                        "rules-widen-cancel",
                        "Keep stricter mode",
                        t,
                        |s| {
                            s.dispatch(Intent::DismissWidening);
                        },
                    ))
                    .child(primary_button(
                        "rules-widen-confirm",
                        "Confirm step-up",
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
