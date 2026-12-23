// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Engine load used by `grdr content test` and `grdr content lint`: one load whose rule semantics match production.

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::sha256_hex;
use grdr_model::Mode;

use crate::detect::engine::SigmaDetectionEngine;
use crate::detect::types::{DetectError, HostProfile, LoadReport, VerifiedDetectionContent};

/// The rule digests an authoring check treats as signed: the pack's verified digests, or every rule's own digest.
pub(crate) fn authoring_rule_digests<'a>(
    raw_rules: impl IntoIterator<Item = &'a str>,
    signed_rule_digests: Option<&BTreeSet<String>>,
) -> BTreeSet<String> {
    match signed_rule_digests {
        Some(signed) => signed.clone(),
        None => raw_rules
            .into_iter()
            .map(|raw| sha256_hex(raw.as_bytes()))
            .collect(),
    }
}

impl SigmaDetectionEngine {
    /// Loads a pack directory's content once for authoring checks, with every rule in `Watch`.
    ///
    /// `signed_rule_digests` are the rule digests the pack's own signature verified against its
    /// trust roots, so rules load exactly as the production loader loads that signed pack. An
    /// unsigned pack passes `None`: its rules are then evaluated as if signed so fixtures still
    /// prove matching, and the unsigned response ceiling is reported by its own lint check.
    pub fn load_for_authoring(
        content: &VerifiedDetectionContent,
        host: &HostProfile,
        signed_rule_digests: Option<&BTreeSet<String>>,
    ) -> Result<(Self, LoadReport), DetectError> {
        let digests = authoring_rule_digests(
            content.raw_rules_yaml.iter().map(String::as_str),
            signed_rule_digests,
        );
        let (mut engine, report) =
            Self::load_internal(content, BTreeMap::new(), host, Some(&digests), true)?;
        let watch_all = engine
            .loaded_rules()
            .map(|rule| (rule.rule_id.clone(), Mode::Watch))
            .collect();
        engine.set_rule_overrides(watch_all);
        Ok((engine, report))
    }
}
