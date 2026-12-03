// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Rules whose approval changes the device itself (kill switch, joining a team), and the action
//! classes that never get a plain click. One manifest declares them; callers route on the class
//! and never compare rule ids. Which pack rules are high risk comes from the pack's own
//! metadata, not from this manifest.

use std::sync::LazyLock;

use serde::Deserialize;

pub const EMBEDDED_SPECIAL_ACTIONS_JSON: &str =
    include_str!("../../../contracts/interface/special_actions.json");

/// The target a kill-switch approval carries to freeze every agent action.
pub const FREEZE_TARGET: &str = "freeze";
/// The target a kill-switch approval carries to end a freeze.
pub const RESUME_TARGET: &str = "resume";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecialActionClass {
    KillSwitch,
    JoinTeam,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecialAction {
    pub rule_id: String,
    pub class: SpecialActionClass,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecialActionManifest {
    pub actions: Vec<SpecialAction>,
    pub high_risk_action_classes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("GRDR-SCHEMA-0100: special actions manifest is invalid: {0}")]
pub struct SpecialActionsError(String);

/// Fails on an unknown field or an unknown class.
pub fn parse_special_actions(json: &str) -> Result<SpecialActionManifest, SpecialActionsError> {
    serde_json::from_str(json).map_err(|e| SpecialActionsError(e.to_string()))
}

static EMBEDDED: LazyLock<Result<SpecialActionManifest, SpecialActionsError>> =
    LazyLock::new(|| parse_special_actions(EMBEDDED_SPECIAL_ACTIONS_JSON));

/// The embedded manifest, or the reason it cannot be read.
pub fn special_actions_manifest() -> Result<&'static SpecialActionManifest, SpecialActionsError> {
    EMBEDDED.as_ref().map_err(Clone::clone)
}

fn embedded_actions() -> &'static [SpecialAction] {
    EMBEDDED
        .as_ref()
        .map_or(&[], |manifest| manifest.actions.as_slice())
}

#[must_use]
pub fn special_action_class(rule_id: &str) -> Option<SpecialActionClass> {
    embedded_actions()
        .iter()
        .find(|a| a.rule_id == rule_id)
        .map(|a| a.class)
}

/// The rule id the product itself uses when it starts an approval of this class.
#[must_use]
pub fn rule_id_for_class(class: SpecialActionClass) -> Option<&'static str> {
    embedded_actions()
        .iter()
        .find(|a| a.class == class)
        .map(|a| a.rule_id.as_str())
}

/// True when the action class is declared high risk.
#[must_use]
pub fn is_high_risk_action_class(action_class: &str) -> bool {
    EMBEDDED.as_ref().is_ok_and(|manifest| {
        manifest
            .high_risk_action_classes
            .iter()
            .any(|class| class == action_class)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_manifest_loads_and_declares_both_classes() {
        let manifest = special_actions_manifest().expect("manifest");
        assert!(!manifest.high_risk_action_classes.is_empty());
        assert_eq!(
            special_action_class("device.kill_switch"),
            Some(SpecialActionClass::KillSwitch)
        );
        assert_eq!(
            special_action_class("enrol.join"),
            Some(SpecialActionClass::JoinTeam)
        );
        assert_eq!(special_action_class("essentials.cred-store.read"), None);
        assert!(rule_id_for_class(SpecialActionClass::KillSwitch).is_some());
        assert!(rule_id_for_class(SpecialActionClass::JoinTeam).is_some());
    }

    #[test]
    fn an_unknown_class_or_field_is_refused() {
        let unknown_class =
            r#"{"actions":[{"rule_id":"x","class":"teleport"}],"high_risk_action_classes":[]}"#;
        assert!(parse_special_actions(unknown_class).is_err());
        let unknown_field = r#"{"actions":[],"high_risk_action_classes":[],"extra":1}"#;
        assert!(parse_special_actions(unknown_field).is_err());
    }

    #[test]
    fn high_risk_is_by_action_class() {
        assert!(is_high_risk_action_class("cred.use"));
        assert!(!is_high_risk_action_class("file.read"));
    }
}
