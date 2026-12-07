// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Desktop screens as route-registry destinations (design/27 section 3.6): a deep link,
//! a `--route` argument or a tray action names a [`RouteId`], and the desktop opens the
//! screen that renders it.

use crate::route_id::{Renderer, RouteId};
use crate::types::Screen;

/// Every desktop screen with the route it renders.
const SCREEN_ROUTES: [(Screen, RouteId); 6] = [
    (Screen::FirstRun, RouteId::Setup),
    (Screen::Home, RouteId::Home),
    (Screen::MyActivity, RouteId::Activity),
    (Screen::Rules, RouteId::ProtectRules),
    (Screen::Privacy, RouteId::SettingsPrivacy),
    (Screen::Settings, RouteId::Settings),
];

impl Screen {
    /// The registry route this screen renders.
    pub fn route(self) -> RouteId {
        SCREEN_ROUTES
            .iter()
            .find(|(screen, _)| *screen == self)
            .map_or(RouteId::Home, |(_, route)| *route)
    }

    /// The screen that shows `route`: its own screen, else the nearest ancestor's, else
    /// the first screen inside it (an area opens on its first page). `None` when the
    /// desktop renders nothing for the route.
    pub fn for_route(route: RouteId) -> Option<Self> {
        let mut cursor = Some(route);
        while let Some(id) = cursor {
            if let Some((screen, _)) = SCREEN_ROUTES.iter().find(|(_, r)| *r == id) {
                return Some(*screen);
            }
            cursor = id.parent();
        }
        SCREEN_ROUTES
            .iter()
            .find(|(_, r)| is_descendant(*r, route))
            .map(|(screen, _)| *screen)
    }
}

impl RouteId {
    /// Whether the desktop app has a screen for this route.
    pub fn renders_on(self, renderer: Renderer) -> bool {
        self.renderers().contains(&renderer)
    }
}

fn is_descendant(mut id: RouteId, ancestor: RouteId) -> bool {
    while let Some(parent) = id.parent() {
        if parent == ancestor {
            return true;
        }
        id = parent;
    }
    false
}
