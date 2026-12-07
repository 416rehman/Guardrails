// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ui_model::{AppVm, Effect, Intent, RouteId, RouteRenderer, Screen, reduce};

const SCREENS: [Screen; 6] = [
    Screen::FirstRun,
    Screen::Home,
    Screen::MyActivity,
    Screen::Rules,
    Screen::Privacy,
    Screen::Settings,
];

#[test]
fn every_route_id_round_trips_through_its_registry_id() {
    for id in RouteId::ALL {
        assert_eq!(RouteId::from_id(id.as_id()), Some(id), "{}", id.as_id());
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{}\"", id.as_id()));
        assert_eq!(serde_json::from_str::<RouteId>(&json).unwrap(), id);
    }
}

#[test]
fn route_ids_are_registry_ids_never_paths() {
    for raw in [
        "/home",
        "privacy",
        "first-run",
        "sessions",
        "../escape",
        "",
        "home/",
    ] {
        assert_eq!(RouteId::from_id(raw), None, "{raw}");
    }
    assert!(serde_json::from_str::<RouteId>("\"privacy\"").is_err());
}

#[test]
fn parents_are_ancestors_in_the_tree() {
    assert_eq!(RouteId::Home.parent(), None);
    assert_eq!(RouteId::SettingsPrivacy.parent(), Some(RouteId::Settings));
    assert_eq!(RouteId::ActivitySessions.parent(), Some(RouteId::Activity));
    for id in RouteId::ALL {
        let mut depth = 0_u8;
        let mut cursor = id.parent();
        while let Some(parent) = cursor {
            depth = depth.saturating_add(1);
            assert!(depth < 8, "parent chain of {} loops", id.as_id());
            cursor = parent.parent();
        }
    }
}

#[test]
fn every_screen_round_trips_through_its_route() {
    for screen in SCREENS {
        let route = screen.route();
        assert!(
            route.renders_on(RouteRenderer::Desktop),
            "{:?} renders {} but the registry has no desktop renderer for it",
            screen,
            route.as_id()
        );
        assert_eq!(Screen::for_route(route), Some(screen));
    }
}

#[test]
fn every_desktop_route_opens_a_screen() {
    for id in RouteId::ALL
        .into_iter()
        .filter(|id| id.renders_on(RouteRenderer::Desktop))
    {
        assert!(
            Screen::for_route(id).is_some(),
            "{} has no screen",
            id.as_id()
        );
    }
}

#[test]
fn routes_resolve_to_the_nearest_screen() {
    assert_eq!(
        Screen::for_route(RouteId::ActivitySessions),
        Some(Screen::MyActivity)
    );
    assert_eq!(Screen::for_route(RouteId::Protect), Some(Screen::Rules));
    assert_eq!(
        Screen::for_route(RouteId::SettingsPreferences),
        Some(Screen::Settings)
    );
    assert_eq!(Screen::for_route(RouteId::RespondFindings), None);
}

#[test]
fn open_web_console_carries_a_typed_route() {
    let mut app = AppVm::demo();
    let effects = reduce(
        &mut app,
        Intent::OpenWebConsole {
            route: RouteId::ActivitySessions,
        },
    );
    assert_eq!(
        effects,
        vec![Effect::OpenWebConsole {
            route: RouteId::ActivitySessions
        }]
    );
}
