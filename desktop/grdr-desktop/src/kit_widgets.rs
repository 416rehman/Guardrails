// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::{MessageKey, has_hidden_chars, sanitize_untrusted_text};
use grdr_ui_model::{Intent, ModeLevel, detect_locale, mode_label};
use rune::{Cursor, El, Shadow, Tx, col, el, row, spacer, text};
use rune_kit::{Divider, Progress, SegmentedControl, State};

use crate::kit::{ChipSurface, DesktopApp};
use crate::theme::{StudioTheme, control, radius, space};
use crate::words::{tr, tr_with};

#[must_use]
pub fn secondary_button(
    key: &str,
    label: &str,
    t: &StudioTheme,
    on_press: impl Fn(&mut DesktopApp) + 'static,
) -> El {
    row()
        .key(key)
        .role("button")
        .label(label)
        .focusable(true)
        .cursor(Cursor::Pointer)
        .continuous_corners()
        .h(control::button())
        .px(space::md())
        .radius(radius::md())
        .fill(t.c.recessed)
        .border(1.0, t.c.border_strong)
        .hover(t.c.hover)
        .press_scale(0.97)
        .focus_ring(2.0, 2.0, t.c.accent)
        .center()
        .child(text(label).font(t.body_strong).color(t.c.ink_primary))
        .on_press(on_press)
}

/// A button that cannot be used: no press handler, out of the focus order, dimmed for assistive
/// technology.
#[must_use]
pub fn locked_button(key: &str, label: &str, t: &StudioTheme) -> El {
    row()
        .key(key)
        .role("button")
        .label(label)
        .disabled(true)
        .continuous_corners()
        .h(control::button())
        .px(space::md())
        .radius(radius::md())
        .fill(t.c.recessed)
        .border(1.0, t.c.border_subtle)
        .center()
        .child(text(label).font(t.body_strong).color(t.c.ink_muted))
}

#[must_use]
pub fn quoted_chip(raw: &str, surface: ChipSurface, t: &StudioTheme) -> El {
    let flagged = has_hidden_chars(raw);
    let safe = sanitize_untrusted_text(raw);
    let max_chars = grdr_wire::limits::embedded_limits().map_or(usize::MAX, |l| {
        usize::try_from(l.desktop_chip_max_chars).unwrap_or(usize::MAX)
    });
    let truncated = safe.chars().count() > max_chars;
    let preview: String = if truncated {
        let kept: String = safe.chars().take(max_chars).collect();
        format!("{kept}\u{2026}")
    } else {
        safe.clone()
    };
    let (fill, border) = match surface {
        ChipSurface::OnCanvas => (t.c.recessed, t.c.border_subtle),
        ChipSurface::OnRecessed => (t.c.canvas, t.c.border_strong),
    };
    let chip = row()
        .px(space::sm())
        .pt(space::xs())
        .pb(space::xs())
        .radius(radius::sm())
        .fill(fill)
        .border(1.0, border)
        .box_shadow(Shadow {
            x: 0.0,
            y: 1.0,
            blur: 2.0,
            spread: 0.0,
            color: t.c.inset_well,
            inset: true,
        })
        .child(text(preview).font(t.mono).color(t.c.ink_primary));
    if !truncated && !flagged {
        return chip;
    }
    let mut stack = col().gap(space::xs()).child(chip);
    if flagged {
        stack = stack.child(
            text(tr(MessageKey::DesktopKitHiddenCharsFlagged))
                .font(t.caption)
                .color(t.c.ask),
        );
    }
    if !truncated {
        return stack;
    }
    let full = safe;
    let copy_label = tr(MessageKey::DesktopKitCopyFullText);
    stack.child(
        row()
            .key(format!("chip-copy-{}", full.len()))
            .role("button")
            .label(copy_label.clone())
            .focusable(true)
            .cursor(Cursor::Pointer)
            .focus_ring(2.0, 2.0, t.c.accent)
            .on_press_tx(move |s: &mut DesktopApp, tx: &mut rune::Tx| {
                tx.copy(full.clone());
                s.dispatch(Intent::CopyText { text: full.clone() });
            })
            .child(text(copy_label).font(t.caption).color(t.c.accent)),
    )
}

#[must_use]
pub fn quoted_box(raw: &str, surface: ChipSurface, t: &StudioTheme) -> El {
    let safe = sanitize_untrusted_text(raw);
    let (fill, border) = match surface {
        ChipSurface::OnCanvas => (t.c.recessed, t.c.border_subtle),
        ChipSurface::OnRecessed => (t.c.canvas, t.c.border_strong),
    };
    col()
        .w_full()
        .px(space::sm())
        .pt(space::sm())
        .pb(space::sm())
        .radius(radius::md())
        .fill(fill)
        .border(1.0, border)
        .box_shadow(Shadow {
            x: 0.0,
            y: 1.0,
            blur: 2.0,
            spread: 0.0,
            color: t.c.inset_well,
            inset: true,
        })
        .child(
            text(safe)
                .font(t.mono)
                .color(t.c.ink_primary)
                .wrap_anywhere()
                .w_full(),
        )
}

#[must_use]
pub fn ledger_header(title: &str, right_meta: &str, t: &StudioTheme) -> El {
    col()
        .w_full()
        .gap(space::sm())
        .child(
            row()
                .w_full()
                .center_y()
                .child(text(title).font(t.section_title).color(t.c.ink_primary))
                .child(spacer())
                .child(text(right_meta).font(t.caption).color(t.c.ink_secondary)),
        )
        .child(Divider::horizontal().build(&t.kit))
}

#[must_use]
pub fn metric_strip(metrics: &[(&str, &str, &str)], t: &StudioTheme) -> El {
    let mut strip = row()
        .w_full()
        .pt(space::md())
        .pb(space::xs())
        .gap(space::md())
        .items_stretch();

    for (idx, &(value, label, note)) in metrics.iter().enumerate() {
        if idx > 0 {
            strip = strip.child(el().w(1.0).h(52.0).fill(t.c.border_subtle));
        }
        strip = strip.child(
            col()
                .grow(1.0)
                .gap(space::xs())
                .child(text(value).font(t.metric_num).color(t.c.ink_primary))
                .child(text(label).font(t.caption).color(t.c.ink_secondary))
                .child(text(note).font(t.caption).color(t.c.ink_muted).wrap()),
        );
    }
    strip
}

#[must_use]
pub fn mode_segmented(
    rule_id: String,
    current: ModeLevel,
    floor_mode: ModeLevel,
    locked: bool,
    read_only: bool,
    t: &StudioTheme,
) -> El {
    let selected = Some(current as usize);
    let locale = detect_locale();
    let names = [
        ModeLevel::Off,
        ModeLevel::Watch,
        ModeLevel::Ask,
        ModeLevel::Block,
    ]
    .map(|mode| mode_label(locale, mode));
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut control = SegmentedControl::new(&name_refs, selected)
        .label(tr_with(
            MessageKey::DesktopKitModeSegmentLabel,
            &[("rule", &rule_id)],
        ))
        .fit()
        .on_pick(move |s: &mut DesktopApp, idx: usize, _: &mut Tx| {
            let next_mode = match idx {
                0 => ModeLevel::Off,
                1 => ModeLevel::Watch,
                2 => ModeLevel::Ask,
                _ => ModeLevel::Block,
            };
            s.dispatch(Intent::SetRuleMode {
                rule_id: rule_id.clone(),
                next_mode,
            });
        });

    if locked || read_only {
        for idx in 0..4 {
            if read_only || idx < (floor_mode as usize) {
                control = control.segment_state(idx, State::Disabled);
            }
        }
    }
    control.build(&t.kit)
}

#[must_use]
pub fn setup_progress(done: usize, total: usize, t: &StudioTheme) -> El {
    let pct = if total == 0 {
        0.0
    } else {
        (done as f32) / (total as f32)
    };
    Progress::new(Some(pct))
        .label(tr_with(
            MessageKey::DesktopKitSetupStepsDone,
            &[("done", &done.to_string()), ("total", &total.to_string())],
        ))
        .show_value()
        .build(&t.kit)
}
