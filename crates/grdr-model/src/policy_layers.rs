// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Layer settings documents: the per-scope rule settings that sit above the packs (design 12
//! section 7). Each setting is `default` (lower layers may change it) or `locked` (lower layers
//! may only make it stricter).

use serde::{Deserialize, Serialize};

use crate::domain::Mode;
use crate::policy::{LayerKind, LayerLock};

/// Audit kind recorded when a lower layer's setting is dropped for widening a locked one.
pub const LAYER_VIOLATION_KIND: &str = "policy.layer-violation";

const CUSTOMER_PACK_PREFIX: &str = "customer";
const ORG_PACK_SUFFIX: &str = "org";
const GROUP_PACK_PREFIX: &str = "group.";
const DEVICE_PACK_PREFIX: &str = "device.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LayerScopeError {
    #[error("the user layer lives on the device and has no server document")]
    UserLayerUnsupported,
    #[error("the {0} layer takes no scope id")]
    IdNotAllowed(&'static str),
    #[error("the {0} layer needs a scope id")]
    IdRequired(&'static str),
}

/// The scope one layer document applies to. Organisation and provider layers act inside the
/// signed-in organisation, so only group and device layers carry an id.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LayerScope {
    pub kind: LayerKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl LayerScope {
    #[must_use]
    pub const fn organisation() -> Self {
        Self {
            kind: LayerKind::Org,
            id: None,
        }
    }

    pub fn new(kind: LayerKind, id: Option<&str>) -> Result<Self, LayerScopeError> {
        let id = id.map(str::trim).filter(|id| !id.is_empty());
        match (kind, id) {
            (LayerKind::User, _) => Err(LayerScopeError::UserLayerUnsupported),
            (LayerKind::Provider | LayerKind::Org, Some(_)) => {
                Err(LayerScopeError::IdNotAllowed(kind.label()))
            }
            (LayerKind::Group | LayerKind::Device, None) => {
                Err(LayerScopeError::IdRequired(kind.label()))
            }
            (_, id) => Ok(Self {
                kind,
                id: id.map(str::to_owned),
            }),
        }
    }

    /// The id of the customer pack this layer owns; the provider layer owns vendor packs only.
    #[must_use]
    pub fn customer_pack_id(&self) -> Option<String> {
        match (self.kind, self.id.as_deref()) {
            (LayerKind::Org, _) => Some(format!("{CUSTOMER_PACK_PREFIX}.{ORG_PACK_SUFFIX}")),
            (LayerKind::Group, Some(id)) => {
                Some(format!("{CUSTOMER_PACK_PREFIX}.{GROUP_PACK_PREFIX}{id}"))
            }
            (LayerKind::Device, Some(id)) => {
                Some(format!("{CUSTOMER_PACK_PREFIX}.{DEVICE_PACK_PREFIX}{id}"))
            }
            _ => None,
        }
    }

    /// The layer that owns `pack_id`; `None` for a pack that is not a customer pack.
    #[must_use]
    pub fn owning_customer_pack(pack_id: &str) -> Option<Self> {
        let rest = pack_id
            .strip_prefix(CUSTOMER_PACK_PREFIX)?
            .strip_prefix('.')?;
        if rest == ORG_PACK_SUFFIX {
            return Self::new(LayerKind::Org, None).ok();
        }
        if let Some(id) = rest.strip_prefix(GROUP_PACK_PREFIX) {
            return Self::new(LayerKind::Group, Some(id)).ok();
        }
        let id = rest.strip_prefix(DEVICE_PACK_PREFIX)?;
        Self::new(LayerKind::Device, Some(id)).ok()
    }

    #[must_use]
    pub fn label(&self) -> String {
        match &self.id {
            Some(id) => format!("{}:{id}", self.kind.label()),
            None => self.kind.label().to_owned(),
        }
    }
}

impl LayerKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Org => "org",
            Self::Group => "group",
            Self::Device => "device",
            Self::User => "user",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerRuleSetting {
    pub rule_id: String,
    pub mode: Mode,
    pub lock: LayerLock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerSettings {
    pub scope: LayerScope,
    pub rules: Vec<LayerRuleSetting>,
}

/// Where an effective setting came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettingSource {
    /// The pack's own mode: no layer sets the rule.
    Pack,
    Layer(LayerScope),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRuleSetting {
    pub rule_id: String,
    pub pack_id: String,
    pub mode: Mode,
    pub lock: LayerLock,
    pub source: SettingSource,
}

/// A layer setting dropped because it widened a locked setting above it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerViolation {
    pub scope: LayerScope,
    pub rule_id: String,
    pub attempted: Mode,
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_ids_follow_the_layer_kind() {
        assert!(LayerScope::new(LayerKind::Org, None).is_ok());
        assert!(
            LayerScope::new(LayerKind::Group, Some(" eng "))
                .is_ok_and(|s| s.id.as_deref() == Some("eng"))
        );
        assert_eq!(
            LayerScope::new(LayerKind::Org, Some("acme")),
            Err(LayerScopeError::IdNotAllowed("org"))
        );
        assert_eq!(
            LayerScope::new(LayerKind::Group, Some("  ")),
            Err(LayerScopeError::IdRequired("group"))
        );
        assert_eq!(
            LayerScope::new(LayerKind::User, None),
            Err(LayerScopeError::UserLayerUnsupported)
        );
    }

    #[test]
    fn owning_layer_is_read_back_from_the_pack_id() {
        for scope in [
            LayerScope::new(LayerKind::Org, None).unwrap(),
            LayerScope::new(LayerKind::Group, Some("eng")).unwrap(),
            LayerScope::new(LayerKind::Device, Some("dev-1")).unwrap(),
        ] {
            let pack_id = scope.customer_pack_id().unwrap();
            assert_eq!(LayerScope::owning_customer_pack(&pack_id), Some(scope));
        }
        assert_eq!(LayerScope::owning_customer_pack("grdr.essentials"), None);
        assert_eq!(LayerScope::owning_customer_pack("customer.team.x"), None);
        assert_eq!(LayerScope::owning_customer_pack("customer.group."), None);
    }

    #[test]
    fn customer_packs_belong_to_the_owning_layer() {
        let group = LayerScope::new(LayerKind::Group, Some("eng")).unwrap();
        assert_eq!(
            group.customer_pack_id().as_deref(),
            Some("customer.group.eng")
        );
        let provider = LayerScope::new(LayerKind::Provider, None).unwrap();
        assert_eq!(provider.customer_pack_id(), None);
    }
}
