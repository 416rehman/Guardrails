// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ui_model::{
    AgentStatusVm, Intent, ModeLevel, OsKind, Screen, ThemeChoice, detect_locale, mode_label,
};
use rune::{Color, Cursor, El, TextStyle, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Divider, IconButton, IconButtonVariant};

pub use crate::app_state::DesktopApp;
use grdr_strings::{BRAND_NAME, MessageKey};

use crate::icons;
use crate::theme::{StudioTheme, control, icon_size, radius, space};
use crate::words::{tr, tr_with};

pub use crate::kit_widgets::{
    ledger_header, locked_button, metric_strip, mode_segmented, quoted_box, quoted_chip,
    secondary_button, setup_progress,
};

#[derive(Clone, Copy)]
pub enum ChipSurface {
    OnCanvas,
    OnRecessed,
}

#[must_use]
pub fn sidebar_rail(app: &DesktopApp, t: &StudioTheme, compact: bool) -> El {
    let nav_items: Vec<(Screen, &str, String, &rune::Icon)> = vec![
        (
            Screen::Home,
            "nav-home",
            tr(MessageKey::NavHome),
            &icons::HOME,
        ),
        (
            Screen::MyActivity,
            "nav-activity",
            tr(MessageKey::NavActivity),
            &icons::ACTIVITY,
        ),
        (
            Screen::Rules,
            "nav-rules",
            tr(MessageKey::NavRules),
            &icons::SHIELD,
        ),
        (
            Screen::FirstRun,
            "nav-first-run",
            tr(MessageKey::DesktopKitNavSetup),
            &icons::LIST,
        ),
        (
            Screen::Privacy,
            "nav-privacy",
            tr(MessageKey::NavPrivacy),
            &icons::EYE,
        ),
        (
            Screen::Settings,
            "nav-settings",
            tr(MessageKey::NavSettings),
            &icons::SLIDERS,
        ),
    ];

    let collapsed = compact || app.sidebar_collapsed;
    let collapse_icon = if collapsed {
        &icons::PANEL_OPEN
    } else {
        &icons::PANEL_CLOSE
    };
    let collapse_label = tr(if collapsed {
        MessageKey::DesktopKitNavExpand
    } else {
        MessageKey::DesktopKitNavCollapse
    });
    let collapse_btn = IconButton::new(collapse_icon)
        .variant(IconButtonVariant::GhostMuted)
        .control_size(ControlSize::Regular)
        .label(collapse_label.as_str())
        .help(collapse_label.as_str())
        .on_press(|s: &mut DesktopApp| {
            s.sidebar_collapsed = !s.sidebar_collapsed;
        })
        .build(&t.kit)
        .key("toggle-sidebar");

    let logo_tile = el()
        .size(space::lg() + space::sm(), space::lg() + space::sm())
        .radius(space::sm())
        .fill(t.c.canvas)
        .border(1.0, t.c.border_subtle)
        .child(
            el().w_full()
                .h_full()
                .pixels_fit(app.brand_mark.pixels(), rune::SurfaceFit::Fit),
        );

    let brand = if collapsed {
        col()
            .key("brand")
            .gap(space::sm())
            .items_center()
            .child(logo_tile)
            .children((!compact).then_some(collapse_btn))
    } else {
        row()
            .key("brand")
            .w_full()
            .gap(space::sm())
            .center_y()
            .padding(space::xs())
            .child(logo_tile)
            .child(
                col()
                    .gap(space::xs())
                    .child(text(BRAND_NAME).font(t.body_strong).color(t.c.ink_primary))
                    .child(
                        text(tr(MessageKey::DesktopKitBrandSubtitle))
                            .font(t.caption)
                            .color(t.c.ink_muted),
                    ),
            )
            .child(spacer())
            .child(collapse_btn)
    };

    let mut nav = col().key("nav-list").gap(space::xs()).w_full();
    for (screen, key, label, glyph) in nav_items {
        let active = app.vm.screen == screen;
        let ink = if active {
            t.c.accent
        } else {
            t.c.ink_secondary
        };
        let icon_color = if active { t.c.accent } else { t.c.ink_muted };
        let label_font = if active { t.body_strong } else { t.body };

        let mut item = row()
            .key(key)
            .role("button")
            .label(label.clone())
            .focusable(true)
            .cursor(Cursor::Pointer)
            .continuous_corners()
            .h(control::nav_row())
            .radius(radius::md())
            .hover_group()
            .hover(t.c.hover)
            .press_scale(0.98)
            .focus_ring(2.0, 2.0, t.c.accent)
            .on_press(move |s: &mut DesktopApp| {
                s.dispatch(Intent::Navigate(screen));
            });

        if active {
            item = item.fill(t.c.accent_soft).border(1.0, Color::TRANSPARENT);
        } else {
            item = item
                .fill(Color::TRANSPARENT)
                .border(1.0, Color::TRANSPARENT);
        }

        if collapsed {
            item = item
                .size(control::nav_row(), control::nav_row())
                .center()
                .child(icon(glyph, icon_size::lg()).color(icon_color));
        } else {
            item = item
                .w_full()
                .px(space::md())
                .center_y()
                .gap(space::sm())
                .child(
                    icon(glyph, icon_size::lg())
                        .color(icon_color)
                        .group_color(t.c.ink_primary),
                )
                .child(
                    text(label)
                        .font(label_font)
                        .color(ink)
                        .group_color(t.c.ink_primary),
                );
            if screen == Screen::Home && !app.vm.home.pending_approvals.is_empty() {
                item = item
                    .child(spacer())
                    .child(attention_count_pill(app.vm.home.pending_approvals.len(), t));
            }
        }
        nav = nav.child(item);
    }

    let (toggle_label, toggle_icon) = match app.vm.preferences.theme {
        ThemeChoice::Light => (tr(MessageKey::DesktopKitThemeToDark), &icons::MOON),
        ThemeChoice::Dark => (tr(MessageKey::DesktopKitThemeToLight), &icons::SUN),
    };

    let rail_w = if collapsed { 68.0 } else { 244.0 };
    let pad_x = if collapsed { 14.0 } else { 16.0 };

    let mut rail = col()
        .key("sidebar-rail")
        .w(rail_w)
        .h_full()
        .gradient(t.c.rail_top, t.c.rail)
        .pt(space::md())
        .pb(space::md())
        .pl(pad_x)
        .pr(pad_x)
        .gap(space::md())
        .border(1.0, t.c.border_subtle)
        .child(brand)
        .child(nav)
        .child(spacer())
        .child(Divider::horizontal().build(&t.kit));

    let setup_confirmed = app
        .vm
        .first_run
        .steps
        .iter()
        .all(|s| s.state == grdr_ui_model::SetupStepState::Done)
        || (app.vm.home.install_profile == grdr_ui_model::InstallProfile::Protected
            && app.vm.home.calls_total > 0);
    let is_offline = matches!(
        app.vm.home.view_state,
        grdr_ui_model::ViewState::Unreachable
            | grdr_ui_model::ViewState::Unavailable
            | grdr_ui_model::ViewState::Error
    );
    let (status_glyph, status_color, status_text) = if app.vm.agent_caller {
        (
            &icons::EYE,
            t.c.ask,
            tr(MessageKey::DesktopKitStatusReadOnly),
        )
    } else if is_offline {
        (
            &icons::SHIELD_ALERT,
            t.c.block,
            tr(MessageKey::DesktopKitStatusOffline),
        )
    } else if matches!(
        app.vm.home.view_state,
        grdr_ui_model::ViewState::Degraded
            | grdr_ui_model::ViewState::Stale
            | grdr_ui_model::ViewState::Partial
    ) {
        (
            &icons::SHIELD_ALERT,
            t.c.ask,
            app.vm.surface_state().label(app.vm.preferences.locale),
        )
    } else if setup_confirmed {
        (
            &icons::SHIELD_CHECK,
            t.c.allow,
            app.vm.surface_state().label(app.vm.preferences.locale),
        )
    } else {
        (
            &icons::LAYERS,
            t.c.ask,
            tr(MessageKey::DesktopKitStatusSetup),
        )
    };

    if collapsed {
        rail = rail.child(
            IconButton::new(toggle_icon)
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Regular)
                .label(toggle_label.as_str())
                .help(toggle_label.as_str())
                .on_press(|s: &mut DesktopApp| s.dispatch(Intent::ToggleTheme))
                .build(&t.kit)
                .key("toggle-theme"),
        );
    } else {
        rail = rail.child(
            col()
                .gap(space::sm())
                .child(
                    row()
                        .gap(space::sm())
                        .center_y()
                        .child(icon(status_glyph, icon_size::md()).color(status_color))
                        .child(text(status_text).font(t.caption).color(t.c.ink_secondary)),
                )
                .child(
                    Button::new(toggle_label.as_str())
                        .icon(toggle_icon)
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut DesktopApp| s.dispatch(Intent::ToggleTheme))
                        .build(&t.kit)
                        .key("toggle-theme"),
                ),
        );
    }
    rail
}

#[must_use]
pub fn primary_button(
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
        .fill(t.c.action_bg)
        .press_scale(0.97)
        .focus_ring(2.0, 2.0, t.c.accent)
        .shadow(2.0, 8.0, t.c.drop_shadow)
        .center()
        .gap(space::sm())
        .child(text(label).font(t.body_strong).color(t.c.action_ink))
        .child(icon(&icons::ARROW_RIGHT, icon_size::md()).color(t.c.action_ink))
        .on_press(on_press)
}

#[must_use]
pub fn attention_count_pill(count: usize, t: &StudioTheme) -> El {
    let font = TextStyle {
        size: t.caption.size,
        weight: 700.0,
        line_height: 14.0,
        ..t.kit.ty.small_medium
    };
    let pill = row()
        .role("status")
        .label(tr_with(
            MessageKey::DesktopKitPendingCount,
            &[("count", &count.to_string())],
        ))
        .h(control::badge())
        .radius(radius::pill())
        .fill(t.c.attention_bg)
        .center()
        .child(text(count.to_string()).font(font).color(t.c.attention_ink));
    if count < 10 {
        pill.w(control::badge())
    } else {
        pill.px(space::sm())
    }
}

#[must_use]
pub fn status_pill(label: &str, bg: Color, fg: Color, t: &StudioTheme) -> El {
    status_pill_with_icon(label, None, bg, fg, t)
}

#[must_use]
pub fn status_pill_with_icon(
    label: &str,
    glyph: Option<&'static rune::Icon>,
    bg: Color,
    fg: Color,
    t: &StudioTheme,
) -> El {
    let font = TextStyle {
        size: t.caption.size,
        weight: 500.0,
        line_height: 14.0,
        ..t.kit.ty.small_medium
    };
    let mut r = row()
        .role("status")
        .label(label)
        .h(control::chip())
        .px(space::sm())
        .radius(radius::md())
        .fill(bg)
        .border(1.0, fg.alpha(0.22))
        .center()
        .gap(space::xs());
    if let Some(g) = glyph {
        r = r.child(icon(g, icon_size::sm()).color(fg));
    }
    r.child(text(label).font(font).color(fg))
}

#[must_use]
pub fn status_inline(
    label: &str,
    glyph: Option<&'static rune::Icon>,
    fg: Color,
    t: &StudioTheme,
) -> El {
    let font = TextStyle {
        size: t.caption.size,
        weight: 500.0,
        line_height: 16.0,
        ..t.caption
    };
    let mut r = row()
        .role("status")
        .label(label)
        .center_y()
        .gap(space::xs());
    if let Some(g) = glyph {
        r = r.child(icon(g, icon_size::md()).color(fg));
    }
    r.child(text(label).font(font).color(fg))
}

#[must_use]
pub fn legend_dot(label: &str, dot_color: Color, t: &StudioTheme) -> El {
    let font = TextStyle {
        size: t.caption.size,
        weight: 500.0,
        line_height: 16.0,
        ..t.caption
    };
    row()
        .center_y()
        .gap(space::sm())
        .child(
            el().size(space::sm(), space::sm())
                .radius(radius::pill())
                .fill(dot_color),
        )
        .child(text(label).font(font).color(t.c.ink_secondary))
}

#[must_use]
pub fn assurance_pill(level: &str, boundary: bool, t: &StudioTheme) -> El {
    let label = match level {
        "AL0" => tr(MessageKey::DesktopKitAssuranceAl0),
        "AL1" => tr(MessageKey::DesktopKitAssuranceAl1),
        "AL2" => tr(MessageKey::DesktopKitAssuranceAl2),
        "AL3" => tr(MessageKey::DesktopKitAssuranceAl3),
        "AL4" => tr(MessageKey::DesktopKitAssuranceAl4),
        other => other.to_owned(),
    };
    let fg = if boundary {
        t.c.allow
    } else {
        t.c.ink_secondary
    };
    status_inline(&label, Some(icons::for_assurance(level)), fg, t)
}

#[must_use]
pub fn mode_pill(mode: ModeLevel, t: &StudioTheme) -> El {
    let (bg, fg) = match mode {
        ModeLevel::Off => (t.c.recessed, t.c.ink_muted),
        ModeLevel::Watch => (t.c.watch_bg, t.c.watch),
        ModeLevel::Ask => (t.c.ask_bg, t.c.ask),
        ModeLevel::Block => (t.c.block_bg, t.c.block),
    };
    status_pill_with_icon(
        &mode_label(detect_locale(), mode),
        Some(icons::for_mode(mode)),
        bg,
        fg,
        t,
    )
}

#[must_use]
pub fn agent_glyph(icon_key: &str) -> &'static rune::Icon {
    match icon_key {
        "nav.tester" | "terminal" => &icons::TERMINAL,
        "layers" => &icons::LAYERS,
        "globe" => &icons::GLOBE,
        "route" => &icons::ROUTE,
        other => meaning_glyph_or(other, &icons::BOX),
    }
}

/// The icon for a meaning key of `contracts/interface/icons.toml` (design/27 section 10). A key
/// whose Lucide icon has no drawn glyph yet shows the generic action icon.
#[must_use]
pub fn meaning_glyph(key: &str) -> &'static rune::Icon {
    meaning_glyph_or(key, &icons::TERMINAL)
}

/// The icon for a meaning key, or `fallback` when the key or its drawn glyph is missing.
fn meaning_glyph_or(key: &str, fallback: &'static rune::Icon) -> &'static rune::Icon {
    let Some(entry) = grdr_strings::ICONS.iter().find(|entry| entry.key == key) else {
        return fallback;
    };
    match entry.lucide {
        "circle-off" => &icons::CIRCLE_OFF,
        "eye" => &icons::EYE,
        "hand" => &icons::HAND,
        "ban" => &icons::BAN,
        "list" => &icons::LIST,
        "binoculars" => &icons::BINOCULARS,
        "route" => &icons::ROUTE,
        "box" => &icons::BOX,
        "shield-check" => &icons::SHIELD_CHECK,
        "lock" => &icons::LOCK,
        "shield-alert" => &icons::SHIELD_ALERT,
        "shield" => &icons::SHIELD,
        "key-round" => &icons::KEY,
        "check-circle" => &icons::CHECK_CIRCLE,
        _ => fallback,
    }
}

#[must_use]
pub fn os_glyph(os: OsKind) -> &'static rune::Icon {
    match os {
        OsKind::Windows => &icons::LAYOUT_GRID,
        OsKind::MacOs => &icons::CPU,
        OsKind::Linux => &icons::TERMINAL,
        OsKind::Unknown => &icons::BOX,
    }
}

#[must_use]
pub fn agent_glyph_from_list(name: &str, agents: &[AgentStatusVm]) -> &'static rune::Icon {
    agents
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(name) || a.id.eq_ignore_ascii_case(name))
        .map_or(&icons::BOX, |a| agent_glyph(&a.icon_key))
}

#[must_use]
pub fn entity_link(
    key: &str,
    glyph: &'static rune::Icon,
    label: &str,
    t: &StudioTheme,
    on_press: impl Fn(&mut DesktopApp) + 'static,
) -> El {
    let link_style = TextStyle {
        size: t.caption.size,
        weight: 500.0,
        line_height: 17.0,
        ..t.body
    };
    row()
        .key(key)
        .role("link")
        .label(label)
        .focusable(true)
        .cursor(Cursor::Pointer)
        .pl(0.0)
        .pr(space::xs())
        .py(space::xs())
        .radius(radius::sm())
        .fill(Color::TRANSPARENT)
        .hover_group()
        .hover(t.c.hover)
        .press(t.c.accent_soft)
        .press_scale(0.98)
        .focus_ring(2.0, 2.0, t.c.accent)
        .center_y()
        .gap(space::xs())
        .child(
            icon(glyph, icon_size::sm())
                .color(t.c.ink_muted)
                .group_color(t.c.accent),
        )
        .child(
            text(label)
                .font(link_style)
                .color(t.c.ink_primary)
                .wrap_anywhere()
                .group_color(t.c.accent),
        )
        .on_press(on_press)
}

/// "Device (OS)", the way an activity row or approval card names the machine.
#[must_use]
pub fn device_label(device: &str, os: OsKind) -> String {
    tr_with(
        MessageKey::DesktopKitDeviceWithOs,
        &[("device", device), ("os", &os.label(detect_locale()))],
    )
}

/// A header meta line such as "3 open": the token's text with the count filled in.
#[must_use]
pub fn count_text(key: MessageKey, count: usize) -> String {
    tr_with(key, &[("count", &count.to_string())])
}
