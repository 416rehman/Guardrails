// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]

mod app_state;
mod icons;
mod ipc_client;
mod ipc_decode;
mod ipc_snapshot;
mod ipc_transport;
mod kit;
mod kit_widgets;
#[cfg(feature = "dev-scenes")]
mod scenes;
mod screens;
mod theme;
mod tokens;
mod viz;
mod words;

use grdr_strings::MessageKey;
use grdr_ui_model::{AppVm, Intent, Screen, ThemeChoice, ViewState, detect_locale};
use kit::DesktopApp;

pub type SceneSpec = (&'static str, fn(&mut DesktopApp));
use crate::theme::{radius, space};
use crate::words::{tr, tr_with};
use rune::{AppSpec, Cx, El, Tx, Waker, col, el, row, text};

const MIN_WINDOW_SIZE: (f32, f32) = (390.0, 640.0);
const WIDE_LAYOUT_WIDTH: f32 = 960.0;

fn parse_route_arg<I>(args: I) -> Option<Screen>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let raw = if let Some(rest) = arg.strip_prefix("--route=") {
            rest.to_owned()
        } else if arg == "--route" {
            iter.next()?
        } else {
            continue;
        };
        return match raw.trim() {
            "home" => Some(Screen::Home),
            "first-run" => Some(Screen::FirstRun),
            "activity" | "sessions" => Some(Screen::MyActivity),
            "rules" => Some(Screen::Rules),
            "privacy" => Some(Screen::Privacy),
            "settings" => Some(Screen::Settings),
            _ => None,
        };
    }
    None
}

fn init() -> DesktopApp {
    let mut app = DesktopApp::boot_live();
    if let Some(screen) = parse_route_arg(std::env::args()) {
        app.vm.screen = screen;
    }
    app
}

/// A fixture scene is on screen: the live poller stays off so the fixture is not replaced.
fn scene_requested() -> bool {
    cfg!(feature = "dev-scenes") && std::env::args().any(|arg| arg == "--scene")
}

fn setup(app: &mut DesktopApp, waker: Waker) {
    if !rune::is_headless() && !scene_requested() {
        app.start_ipc(waker);
    }
}

fn poll(app: &mut DesktopApp, _elapsed: f64, _tx: &mut Tx) -> bool {
    app.apply_pending_updates()
}

fn active_view_state(vm: &AppVm) -> ViewState {
    match vm.screen {
        Screen::FirstRun => vm.first_run.view_state,
        Screen::Home => vm.home.view_state,
        Screen::MyActivity => vm.activity.view_state,
        Screen::Rules => vm.rules.view_state,
        Screen::Privacy => vm.privacy.view_state,
        Screen::Settings => vm.settings.view_state,
    }
}

fn active_status_detail(vm: &AppVm) -> Option<&str> {
    match vm.screen {
        Screen::FirstRun => vm.first_run.status_detail.as_deref(),
        Screen::Home => vm.home.status_detail.as_deref(),
        Screen::MyActivity => vm.activity.status_detail.as_deref(),
        Screen::Rules => vm.rules.status_detail.as_deref(),
        Screen::Privacy => vm.privacy.status_detail.as_deref(),
        Screen::Settings => vm.settings.status_detail.as_deref(),
    }
}

fn view_state_banner(vm: &AppVm, t: &theme::StudioTheme, compact: bool) -> Option<El> {
    let state = active_view_state(vm);
    let summary = state.banner_summary(detect_locale())?;
    let detail = active_status_detail(vm).filter(|d| !d.trim().is_empty());
    let banner_text = if let Some(info) = detail {
        tr_with(
            MessageKey::DesktopKitBannerWithDetail,
            &[("summary", &summary), ("detail", info)],
        )
    } else {
        summary
    };
    let dot_color = match state {
        ViewState::Ready | ViewState::Empty => t.c.allow,
        ViewState::Loading | ViewState::Partial | ViewState::Lagging => t.c.watch,
        ViewState::Stale | ViewState::Degraded | ViewState::ReadOnlyAgent => t.c.ask,
        ViewState::Unreachable | ViewState::Unavailable | ViewState::Error => t.c.block,
    };
    let mut bar = if compact { col() } else { row().center_y() }
        .key("view-state-banner")
        .w_full()
        .px(space::md())
        .pt(space::sm())
        .pb(space::sm())
        .radius(radius::md())
        .gap(space::sm())
        .fill(t.c.recessed)
        .border(1.0, t.c.border_subtle)
        .child(
            row()
                .grow(1.0)
                .min_w(0.0)
                .gap(space::sm())
                .center_y()
                .child(
                    el().size(space::sm(), space::sm())
                        .radius(radius::pill())
                        .fill(dot_color),
                )
                .child(
                    text(banner_text)
                        .font(t.caption)
                        .color(t.c.ink_primary)
                        .wrap(),
                ),
        );

    if state.is_attention() && vm.screen != Screen::Settings {
        let diagnostics = kit::secondary_button(
            "banner-diag-btn",
            &tr(MessageKey::DesktopActionRunDiagnostics),
            t,
            |s| {
                s.dispatch(Intent::TriggerDiagnostics);
            },
        );
        let mut actions = row().flex_wrap().gap(space::sm()).child(diagnostics);
        if state == ViewState::ReadOnlyAgent {
            actions = actions.child(kit::secondary_button(
                "banner-web-btn",
                &tr(MessageKey::DesktopActionOpenWebConsole),
                t,
                |s| {
                    s.dispatch(Intent::OpenWebConsole {
                        route: "home".to_owned(),
                    });
                },
            ));
        }
        bar = bar.child(actions);
    }
    Some(bar)
}

fn view(app: &DesktopApp, cx: &mut Cx<DesktopApp>) -> El {
    let compact = cx
        .layout_with("desktop-shell", |[_, _, width, _]| {
            width < WIDE_LAYOUT_WIDTH
        })
        .unwrap_or(false);
    let t = theme::build_theme_with_contrast(app.vm.preferences.theme, app.vm.preferences.contrast);
    let page = match app.vm.screen {
        Screen::FirstRun => screens::first_run::render(app, &t),
        Screen::Home => screens::home::render(app, &t, compact),
        Screen::MyActivity => screens::activity::render(app, &t),
        Screen::Rules => screens::rules::render(app, &t),
        Screen::Privacy => screens::privacy::render(app, &t),
        Screen::Settings => screens::settings::render(app, &t),
    };

    let is_home = app.vm.screen == Screen::Home;
    let padding = if compact { space::sm() } else { space::lg() };
    let mut content = col()
        .key("content-area")
        .w_full()
        .padding(padding)
        .gap(space::md());

    if let Some(banner) = view_state_banner(&app.vm, &t, compact) {
        content = content.child(banner);
    }

    if let Some(notice) = &app.last_notice {
        content = content.child(
            row()
                .key("notice-banner")
                .w_full()
                .px(space::md())
                .pt(space::sm())
                .pb(space::sm())
                .radius(radius::md())
                .fill(t.c.accent_soft)
                .border(1.0, t.c.accent)
                .child(
                    text(notice)
                        .font(t.caption)
                        .color(t.c.ink_primary)
                        .wrap()
                        .grow(1.0),
                ),
        );
    }

    content = content.child(page);

    let mut stage = el()
        .key("stage-area")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .fill(t.c.canvas);
    if is_home && !compact {
        let wave_img = if matches!(app.vm.preferences.theme, ThemeChoice::Dark) {
            &app.hero_wave_dark
        } else {
            &app.hero_wave_light
        };
        let wave_backdrop = el()
            .key("home-hero-wave")
            .pin(Some(0.0), Some(0.0), Some(0.0), None)
            .h(320.0)
            .child(
                el().w_full()
                    .h_full()
                    .pixels_fit(wave_img.pixels(), rune::SurfaceFit::Fill),
            )
            .child(
                el().pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                    .linear_gradient(
                        std::f32::consts::PI,
                        [
                            (0.0, rune::Color::TRANSPARENT),
                            (0.28, rune::Color::TRANSPARENT),
                            (0.84, t.c.canvas),
                            (1.0, t.c.canvas),
                        ],
                    ),
            )
            .child(
                el().pin(Some(0.0), Some(0.0), None, Some(0.0))
                    .w(280.0)
                    .linear_gradient(
                        std::f32::consts::FRAC_PI_2,
                        [(0.0, t.c.canvas), (1.0, rune::Color::TRANSPARENT)],
                    ),
            );
        stage = stage.child(wave_backdrop);
    }
    let content = col()
        .key("page-scroll")
        .w_full()
        .h_full()
        .scroll(rune::ScrollSpec {
            stick_bottom: false,
        })
        .child(content);

    rune_kit::root(
        row()
            .key("desktop-shell")
            .w_full()
            .h_full()
            .fill(t.c.canvas)
            .child(kit::sidebar_rail(app, &t, compact))
            .child(stage.child(content)),
        std::iter::empty(),
    )
}

#[cfg(feature = "dev-scenes")]
fn dev_scenes() -> &'static [SceneSpec] {
    scenes::SCENES
}

#[cfg(not(feature = "dev-scenes"))]
fn dev_scenes() -> &'static [SceneSpec] {
    &[]
}

fn main() {
    #[cfg(windows)]
    grdr_ui_model::set_os_locale_tag(grdr_peer_os::windows_user_locale_tag());
    rune::run(AppSpec {
        scenes: dev_scenes(),
        setup: Some(setup),
        poll: Some(poll),
        min_size: Some(MIN_WINDOW_SIZE),
        ..AppSpec::new(grdr_strings::BRAND_NAME, (1240.0, 820.0), init, view)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_ui_model::InstallProfile;
    use rune::{Env, Runtime};

    #[test]
    fn live_boot_starts_without_demo_numbers() {
        let vm = AppVm::loading(
            ipc_transport::detect_profile(),
            ipc_transport::current_os_kind(),
            ipc_transport::detect_hostname(),
        );
        assert_eq!(vm.view_state, ViewState::Loading);

        let app = DesktopApp::boot_live();
        assert_eq!(app.vm.home.calls_total, 0);
        assert_ne!(app.vm.home.daemon_version, "0.1.0-preview");
        let expected_state = if ipc_transport::detect_agent_caller() {
            ViewState::ReadOnlyAgent
        } else {
            ViewState::Loading
        };
        assert_eq!(app.vm.view_state, expected_state);
    }

    #[cfg(feature = "dev-scenes")]
    #[test]
    fn every_screen_builds_and_renders_cleanly_on_both_themes() {
        for (name, setup_scene) in scenes::SCENES {
            let mut app = init();
            setup_scene(&mut app);
            let dark = matches!(app.vm.preferences.theme, ThemeChoice::Dark);
            let mut rt = Runtime::new(app, view, (1240.0, 820.0), Env::new(dark, 1.0));
            rt.frame(0.0);
            assert!(
                rt.find("desktop-shell").is_some(),
                "scene {name} failed to mount desktop-shell"
            );
        }
    }

    #[test]
    fn clicking_sidebar_navigates_to_rules_and_privacy() {
        let mut app = DesktopApp::new(AppVm::demo());
        app.vm.screen = Screen::Home;
        let mut rt = Runtime::new(app, view, (1240.0, 820.0), Env::new(false, 1.0));
        rt.frame(0.0);

        let (rx, ry) = rt.find("nav-rules").expect("nav-rules missing");
        rt.pointer_down(rx, ry);
        rt.pointer_up(rx, ry);
        rt.frame(0.016);
        assert_eq!(rt.state.vm.screen, Screen::Rules);
        assert!(rt.find("screen-rules").is_some());

        let (px, py) = rt.find("nav-privacy").expect("nav-privacy missing");
        rt.pointer_down(px, py);
        rt.pointer_up(px, py);
        rt.frame(0.016);
        assert_eq!(rt.state.vm.screen, Screen::Privacy);
        assert!(rt.find("screen-privacy").is_some());

        let (sx, sy) = rt.find("toggle-sidebar").expect("toggle-sidebar missing");
        rt.pointer_down(sx, sy);
        rt.pointer_up(sx, sy);
        rt.frame(0.016);
        assert!(rt.state.sidebar_collapsed);
    }

    #[test]
    fn waiting_approval_controls_fit_at_compact_and_desktop_widths() {
        for (width, height) in [(390.0, 844.0), (1280.0, 820.0)] {
            let mut app = DesktopApp::new(AppVm::demo());
            app.vm.screen = Screen::Home;
            let mut rt = Runtime::new(app, view, (width, height), Env::new(false, 1.0));
            rt.frame(0.0);
            rt.frame(0.016);
            for key in ["hero-review-btn", "home-why-btn-0", "review-apr-0"] {
                let (x, y) = rt.find(key).expect("approval control missing");
                assert!(
                    x > 0.0 && x < width && y > 0.0 && y < height,
                    "{key} at {width}px"
                );
            }
            assert_eq!(
                rt.find("toggle-sidebar").is_none(),
                width < WIDE_LAYOUT_WIDTH
            );
        }
    }

    #[test]
    fn settings_profile_widening_renders_confirmation_banner() {
        let mut app = DesktopApp::new(AppVm::demo());
        app.dispatch(Intent::SelectInstallProfile(InstallProfile::User));
        app.vm.screen = Screen::Settings;
        let mut rt = Runtime::new(app, view, (1240.0, 820.0), Env::new(false, 1.0));
        rt.frame(0.0);
        assert!(rt.find("settings-widening-card").is_some());
        assert_eq!(rt.state.vm.home.install_profile, InstallProfile::Protected);
    }

    #[test]
    fn route_cli_flag_and_rules_widening_banner_work() {
        assert_eq!(
            parse_route_arg([
                "grdr-desktop".to_owned(),
                "--route".to_owned(),
                "privacy".to_owned()
            ]),
            Some(Screen::Privacy)
        );
        assert_eq!(
            parse_route_arg(["grdr-desktop".to_owned(), "--route=rules".to_owned()]),
            Some(Screen::Rules)
        );
        assert_eq!(
            parse_route_arg(["grdr-desktop".to_owned(), "--route=sessions".to_owned()]),
            Some(Screen::MyActivity)
        );
        assert_eq!(
            parse_route_arg([
                "grdr-desktop".to_owned(),
                "--route".to_owned(),
                "../evil".to_owned()
            ]),
            None
        );

        let mut app = DesktopApp::new(AppVm::demo());
        app.dispatch(Intent::SetRuleMode {
            rule_id: "essentials.cred-store.read".to_owned(),
            next_mode: grdr_ui_model::ModeLevel::Watch,
        });
        app.vm.screen = Screen::Rules;
        let mut rt = Runtime::new(app, view, (1240.0, 820.0), Env::new(false, 1.0));
        rt.frame(0.0);
        assert!(rt.find("rules-widening-card").is_some());
    }
}
