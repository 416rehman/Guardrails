// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The action and entity registries (design/27 sections 15.4 and 15.5): one row per action
//! and per kind of object, shared by the palette, page menus, row menus and shortcuts.

use std::collections::BTreeMap;

pub const ACTIONS_FILE: &str = "contracts/interface/actions.toml";
pub const ENTITIES_FILE: &str = "contracts/interface/entities.toml";
pub const ACTIONS_SCHEMA: &str = "grdr.actions.v1alpha1";
pub const ENTITIES_SCHEMA: &str = "grdr.entities.v1alpha1";
/// Steps a palette flow may ask for before it opens a screen of its own (section 15.3).
pub const MAX_PARAMS: usize = 3;
pub const NAV_PREFIX: &str = "nav.";
pub const OPEN_PREFIX: &str = "open.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cardinality {
    One,
    Many,
}

/// How much of a person's data an action shows or sends, by the proto `DataClass` wire names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Disclosure {
    Structural,
    Identifier,
    Content,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Palette,
    More,
    Row,
    ContextMenu,
}

/// Route search keys a `navigate` effect may carry over from the current page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepKey {
    Range,
    Filter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterOp {
    Add,
    Exclude,
    Only,
    Group,
    NarrowTime,
}

/// Things the shell does by itself, with no server call (section 15.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientVerb {
    OpenPalette,
    ToggleTheme,
    ToggleSidebar,
    ToggleTechnicalDetail,
    CopyLink,
    CopyAsApiCall,
    SwitchLocale,
    SwitchScope,
    ClearRecent,
    ShowShortcuts,
    FocusFilter,
    CloseDrawer,
    DenyApproval,
    ActivateApproval,
    ListNext,
    ListPrevious,
    ListPreview,
    ListOpen,
    OpenSelectionActions,
    TogglePicker,
    ToggleLive,
    NextFlagged,
    PreviousFlagged,
    NextTurn,
    PreviousTurn,
    NextMatch,
    PreviousMatch,
    FilterToValue,
    ExcludeValue,
    ToggleSelection,
    OpenSession,
    ToggleInspector,
    ZoomOut,
}

/// A language-token reference or a pattern placeholder that a row may carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParamType {
    Pick(String),
    Enum(String),
    Duration,
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamSpec {
    pub name: String,
    pub ty: ParamType,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectSpec {
    pub kind: String,
    pub cardinality: Cardinality,
}

/// Matches the subject's enum-valued state (`field` holds one of `values` of `enum_name`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateMatch {
    pub field: String,
    pub enum_name: String,
    pub values: Vec<String>,
}

/// The closed set of matchers of section 15.4; never an expression language.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WhenSpec {
    pub routes: Vec<String>,
    pub scopes: Vec<String>,
    pub state: Option<StateMatch>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    Navigate {
        route: String,
        params: BTreeMap<String, String>,
        query: Option<String>,
        keep: Vec<KeepKey>,
    },
    Filter {
        op: FilterOp,
        field: String,
        value: Option<String>,
    },
    Rpc {
        method: String,
        values: BTreeMap<String, String>,
    },
    Flow {
        flow: String,
    },
    Client(ClientVerb),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionSpec {
    pub id: String,
    pub title: String,
    pub keywords: String,
    pub icon: String,
    pub area: String,
    pub subject: Option<SubjectSpec>,
    pub when: WhenSpec,
    pub params: Vec<ParamSpec>,
    pub effect: Effect,
    pub inverse: Option<String>,
    pub placements: Vec<Placement>,
    pub disclosure: Disclosure,
}

/// A multi-step flow an `Effect::Flow` opens: a route of kind `flow` or a registered pattern,
/// and the method that finally applies it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowSpec {
    pub id: String,
    pub route: Option<String>,
    pub pattern: Option<String>,
    pub method: String,
}

/// Which search value of the opening page carries the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenValue {
    Id,
    Label,
    LabelLower,
}

/// The page that opens an object in the console shell until the object's own route renders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenSpec {
    pub route: String,
    pub param: String,
    pub value: OpenValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntitySpec {
    pub kind: String,
    pub id_prefix: Option<String>,
    pub resource_pattern: String,
    pub icon: String,
    pub noun: String,
    pub title_field: String,
    pub title_class: Disclosure,
    pub subtitle: String,
    pub detail_route: String,
    pub open: Option<OpenSpec>,
    pub search: bool,
    pub requires: String,
    pub identity_sensitive: bool,
    pub default_actions: Vec<String>,
}

/// What an action needs and records, taken from its target and never written in a row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Derived {
    pub permission: String,
    pub requires: String,
    pub scopes: Vec<String>,
    pub confirm: String,
    pub audit: String,
    pub route: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAction {
    pub spec: ActionSpec,
    pub derived: Derived,
    pub generated: bool,
}

/// Rows as written in `actions.toml` and `entities.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionSources {
    pub actions: Vec<ActionSpec>,
    pub flows: Vec<FlowSpec>,
    pub entities: Vec<EntitySpec>,
}

/// The registry with `nav.*` and `open.*` rows generated and every derived field filled in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionRegistry {
    pub actions: Vec<ResolvedAction>,
    pub flows: Vec<FlowSpec>,
    pub entities: Vec<EntitySpec>,
}

macro_rules! closed_enum {
    ($ty:ident { $($variant:ident => $word:literal),+ $(,)? }) => {
        impl $ty {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn parse(raw: &str) -> Option<Self> {
                match raw {
                    $($word => Some(Self::$variant),)+
                    _ => None,
                }
            }

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $word,)+
                }
            }

            /// Every word, for messages that tell the author what to write.
            pub fn words() -> String {
                Self::ALL.iter().map(|v| v.as_str()).collect::<Vec<_>>().join(", ")
            }
        }
    };
}

closed_enum!(Cardinality { One => "one", Many => "many" });
closed_enum!(Disclosure {
    Structural => "structural",
    Identifier => "identifier",
    Content => "content",
});
closed_enum!(Placement {
    Palette => "palette",
    More => "more",
    Row => "row",
    ContextMenu => "context-menu",
});
closed_enum!(KeepKey { Range => "range", Filter => "filter" });
closed_enum!(FilterOp {
    Add => "add",
    Exclude => "exclude",
    Only => "only",
    Group => "group",
    NarrowTime => "narrow_time",
});
closed_enum!(OpenValue {
    Id => "id",
    Label => "label",
    LabelLower => "label-lower",
});
closed_enum!(ClientVerb {
    OpenPalette => "open-palette",
    ToggleTheme => "toggle-theme",
    ToggleSidebar => "toggle-sidebar",
    ToggleTechnicalDetail => "toggle-technical-detail",
    CopyLink => "copy-link",
    CopyAsApiCall => "copy-as-api-call",
    SwitchLocale => "switch-locale",
    SwitchScope => "switch-scope",
    ClearRecent => "clear-recent",
    ShowShortcuts => "show-shortcuts",
    FocusFilter => "focus-filter",
    CloseDrawer => "close-drawer",
    DenyApproval => "deny-approval",
    ActivateApproval => "activate-approval",
    ListNext => "list-next",
    ListPrevious => "list-previous",
    ListPreview => "list-preview",
    ListOpen => "list-open",
    OpenSelectionActions => "open-selection-actions",
    TogglePicker => "toggle-picker",
    ToggleLive => "toggle-live",
    NextFlagged => "next-flagged",
    PreviousFlagged => "previous-flagged",
    NextTurn => "next-turn",
    PreviousTurn => "previous-turn",
    NextMatch => "next-match",
    PreviousMatch => "previous-match",
    FilterToValue => "filter-to-value",
    ExcludeValue => "exclude-value",
    ToggleSelection => "toggle-selection",
    OpenSession => "open-session",
    ToggleInspector => "toggle-inspector",
    ZoomOut => "zoom-out",
});

impl ParamType {
    /// Parses `pick:<kind>`, `enum:<Enum>`, `duration` or `text:<token>`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.split_once(':') {
            Some(("pick", kind)) if !kind.is_empty() => Some(Self::Pick(kind.to_owned())),
            Some(("enum", name)) if !name.is_empty() => Some(Self::Enum(name.to_owned())),
            Some(("text", token)) if !token.is_empty() => Some(Self::Text(token.to_owned())),
            None if raw == "duration" => Some(Self::Duration),
            _ => None,
        }
    }

    pub fn render(&self) -> String {
        match self {
            Self::Pick(kind) => format!("pick:{kind}"),
            Self::Enum(name) => format!("enum:{name}"),
            Self::Duration => "duration".to_owned(),
            Self::Text(token) => format!("text:{token}"),
        }
    }
}

impl Effect {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Navigate { .. } => "navigate",
            Self::Filter { .. } => "filter",
            Self::Rpc { .. } => "rpc",
            Self::Flow { .. } => "flow",
            Self::Client(_) => "client",
        }
    }
}

impl ActionRegistry {
    pub fn action(&self, id: &str) -> Option<&ResolvedAction> {
        self.actions.iter().find(|a| a.spec.id == id)
    }

    pub fn entity(&self, kind: &str) -> Option<&EntitySpec> {
        self.entities.iter().find(|e| e.kind == kind)
    }

    pub fn flow(&self, id: &str) -> Option<&FlowSpec> {
        self.flows.iter().find(|f| f.id == id)
    }
}
