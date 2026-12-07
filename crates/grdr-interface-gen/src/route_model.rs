// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The route registry, schema v2 (design/27 sections 3.2 to 3.7).

use std::collections::BTreeMap;

pub const ROUTES_FILE: &str = "contracts/interface/routes.toml";
pub const PERMISSIONS_FILE: &str = "contracts/interface/permissions.toml";
pub const ROUTES_SCHEMA: i64 = 2;
/// Routed levels below the scope (area, page, tab); object ids do not count.
pub const MAX_DEPTH: usize = 3;
pub const MAX_TABS: usize = 7;

/// What a route row is (design/27 section 3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RouteKind {
    Area,
    Page,
    Object,
    Tab,
    Flow,
    SettingsPage,
}

/// The page template a row renders with (design/27 section 3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Template {
    Overview,
    Collection,
    Queue,
    Object,
    Settings,
    Workspace,
    Flow,
}

/// A surface that renders routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Renderer {
    Web,
    Desktop,
    Tray,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupKind {
    Rail,
    Settings,
}

/// How a search key's value is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchKeyType {
    Text,
    Id,
    Count,
    View,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmSpec {
    pub id: String,
    pub scopes: Vec<String>,
    pub home: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequirementSpec {
    pub id: String,
    pub realm: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopicSpec {
    pub id: String,
    pub query_keys: Vec<String>,
    pub invalidates_all: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchKeySpec {
    pub id: String,
    pub key_type: SearchKeyType,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FragmentSpec {
    pub id: String,
    pub keys: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSpec {
    pub id: String,
    pub realm: String,
    pub kind: GroupKind,
    pub order: i64,
    pub title: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionSpec {
    pub id: String,
    pub realm: String,
}

/// One `[[route]]` row as written. Inherited fields stay `None` until resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    pub id: String,
    pub parent: Option<String>,
    pub kind: RouteKind,
    pub segment: String,
    pub template: Option<Template>,
    pub group: Option<String>,
    pub order: Option<i64>,
    pub title: String,
    pub title_by_scope: BTreeMap<String, String>,
    pub purpose: String,
    pub icon: Option<String>,
    pub object_type: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub requires: Option<String>,
    pub permission: Option<String>,
    pub default_child: Option<String>,
    pub time_scoped: bool,
    pub search: Vec<String>,
    pub views: Vec<String>,
    pub live_topics: Vec<String>,
    pub attention: Option<String>,
    pub palette: Option<bool>,
    pub renderers: Vec<Renderer>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteRegistry {
    pub realms: Vec<RealmSpec>,
    pub requirements: Vec<RequirementSpec>,
    pub topics: Vec<TopicSpec>,
    pub attention: Vec<String>,
    pub search_keys: Vec<SearchKeySpec>,
    pub fragments: Vec<FragmentSpec>,
    pub groups: Vec<GroupSpec>,
    pub permissions: Vec<PermissionSpec>,
    pub routes: Vec<RouteSpec>,
}

/// What a row is on one renderer: its own screen, or a redirect to its `default_child`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    Absent,
    Screen,
    Redirect,
}

/// A row with every inherited field filled in and its URL path computed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedRoute {
    pub spec: RouteSpec,
    pub realm: String,
    /// The parent route id, or `None` for a row directly under its realm.
    pub parent_route: Option<String>,
    pub template: Template,
    pub path: String,
    pub depth: usize,
    pub scopes: Vec<String>,
    pub requires: String,
    pub permission: String,
    pub palette: bool,
    /// Search keys from the row's fragments, in fragment order.
    pub search_keys: Vec<String>,
    /// Ancestors from the area down to this row.
    pub trail: Vec<String>,
    /// Child pages, settings pages or tabs in `order`.
    pub nav_children: Vec<String>,
    pub web: Presence,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteTree {
    pub registry: RouteRegistry,
    pub routes: Vec<ResolvedRoute>,
}

impl RouteKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "area" => Some(Self::Area),
            "page" => Some(Self::Page),
            "object" => Some(Self::Object),
            "tab" => Some(Self::Tab),
            "flow" => Some(Self::Flow),
            "settings-page" => Some(Self::SettingsPage),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Area => "area",
            Self::Page => "page",
            Self::Object => "object",
            Self::Tab => "tab",
            Self::Flow => "flow",
            Self::SettingsPage => "settings-page",
        }
    }

    /// Kinds that appear in a rail, a sub-navigation or a tab row.
    pub const fn is_navigable(self) -> bool {
        matches!(
            self,
            Self::Area | Self::Page | Self::SettingsPage | Self::Tab
        )
    }

    /// Kinds that are listed under their parent and so pick its `default_child`.
    pub const fn is_nav_child(self) -> bool {
        matches!(self, Self::Page | Self::SettingsPage | Self::Tab)
    }

    pub const fn needs_icon(self) -> bool {
        matches!(self, Self::Area | Self::Page | Self::Object | Self::Flow)
    }

    pub const fn default_palette(self) -> bool {
        matches!(
            self,
            Self::Area | Self::Page | Self::SettingsPage | Self::Flow
        )
    }
}

impl Template {
    pub const ALL: [Self; 7] = [
        Self::Overview,
        Self::Collection,
        Self::Queue,
        Self::Object,
        Self::Settings,
        Self::Workspace,
        Self::Flow,
    ];

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == raw)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Collection => "collection",
            Self::Queue => "queue",
            Self::Object => "object",
            Self::Settings => "settings",
            Self::Workspace => "workspace",
            Self::Flow => "flow",
        }
    }
}

impl Renderer {
    pub const ALL: [Self; 3] = [Self::Web, Self::Desktop, Self::Tray];

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == raw)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Desktop => "desktop",
            Self::Tray => "tray",
        }
    }

    pub const fn variant(self) -> &'static str {
        match self {
            Self::Web => "Web",
            Self::Desktop => "Desktop",
            Self::Tray => "Tray",
        }
    }
}

impl GroupKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "rail" => Some(Self::Rail),
            "settings" => Some(Self::Settings),
            _ => None,
        }
    }
}

impl SearchKeyType {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "text" => Some(Self::Text),
            "id" => Some(Self::Id),
            "count" => Some(Self::Count),
            "view" => Some(Self::View),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Id => "id",
            Self::Count => "count",
            Self::View => "view",
        }
    }
}

impl Presence {
    pub const fn as_ts(self) -> &'static str {
        match self {
            Self::Absent => "null",
            Self::Screen => "\"screen\"",
            Self::Redirect => "\"redirect\"",
        }
    }
}

impl RouteSpec {
    pub fn renders_on(&self, renderer: Renderer) -> bool {
        self.renderers.contains(&renderer)
    }
}

impl RouteRegistry {
    pub fn route(&self, id: &str) -> Option<&RouteSpec> {
        self.routes.iter().find(|r| r.id == id)
    }

    pub fn realm(&self, id: &str) -> Option<&RealmSpec> {
        self.realms.iter().find(|r| r.id == id)
    }

    pub fn group(&self, id: &str) -> Option<&GroupSpec> {
        self.groups.iter().find(|g| g.id == id)
    }

    pub fn fragment(&self, id: &str) -> Option<&FragmentSpec> {
        self.fragments.iter().find(|f| f.id == id)
    }

    /// Rows whose `parent` is `id`, in file order.
    pub fn children<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a RouteSpec> + 'a {
        self.routes
            .iter()
            .filter(move |r| r.parent.as_deref() == Some(id))
    }
}

impl RouteTree {
    pub fn route(&self, id: &str) -> Option<&ResolvedRoute> {
        self.routes.iter().find(|r| r.spec.id == id)
    }

    pub fn in_realm<'a>(&'a self, realm: &'a str) -> impl Iterator<Item = &'a ResolvedRoute> + 'a {
        self.routes.iter().filter(move |r| r.realm == realm)
    }
}
