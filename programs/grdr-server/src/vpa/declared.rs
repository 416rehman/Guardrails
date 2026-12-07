// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::path::Path;

use grdr_integrations::manifest::SecretRef;
use grdr_integrations::{CalloutProvider, JwksCache, VpaReplayAndEnvTracker};
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{CodedError, OnFailure};
use grdr_schema::limits::ServerIntegrationsLimits;
use serde::{Deserialize, Serialize};

use crate::store::outbox::bootstrap::read_trusted_file;
use crate::store::outbox::tuning::tuning;

const INSTANCES_FILE_ENV: &str = "GRDR_VPA_INSTANCES_FILE";

/// The vendor a hook instance answers for, with what that vendor's calls are checked against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "vendor", rename_all = "snake_case", deny_unknown_fields)]
pub enum VpaVendor {
    /// Calls signed with the Standard Webhooks scheme. The secret holds the raw signing key.
    AnthropicInferenceHooks { signing_secret: SecretRef },
    /// Calls carrying an Entra bearer token signed with RS256.
    CopilotStudio {
        allowed_issuers: BTreeSet<String>,
        allowed_audiences: BTreeSet<String>,
        allowed_appids: BTreeSet<String>,
        jwks_url: String,
        jwks_ttl_secs: i64,
        jwks_min_refetch_secs: i64,
    },
}

/// An outside guardrail service consulted after the local verdict. It can only tighten it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalloutSpec {
    pub provider: CalloutProvider,
    #[serde(default)]
    pub credential: Option<SecretRef>,
    /// Sending content to an outside service needs the organisation's content or
    /// redacted-arguments grant; the declaration states that it holds one.
    pub content_grant: bool,
}

/// One endpoint a vendor calls, declared by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpaInstanceSpec {
    pub organisation_id: String,
    pub instance_id: String,
    #[serde(flatten)]
    pub vendor: VpaVendor,
    pub pseudonym_key: SecretRef,
    /// What the vendor does when this server fails to answer, as the administrator set it there.
    pub vendor_on_failure: OnFailure,
    /// Record what would be denied but always allow.
    #[serde(default)]
    pub shadow_mode: bool,
    #[serde(default)]
    pub callouts: Vec<CalloutSpec>,
}

/// A running instance: its declaration and the state its checks keep between calls.
pub(crate) struct VpaInstance {
    pub(crate) spec: VpaInstanceSpec,
    pub(crate) tracker: VpaReplayAndEnvTracker,
    pub(crate) jwks: Option<JwksCache>,
}

impl VpaInstanceSpec {
    pub fn validate(
        &self,
        limits: &ServerIntegrationsLimits,
        org: &grdr_ports::OrgId,
    ) -> Result<(), CodedError> {
        let problem = if self.organisation_id != org.as_str() {
            Some("organisation_id must be the console tenant")
        } else if self.instance_id.is_empty()
            || self.instance_id.chars().count() > limits.identifier_max_chars
            || !self
                .instance_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            Some(
                "instance_id is empty, too long or uses characters other than letters, digits, `-`, `_` and `.`",
            )
        } else if self.callouts.iter().any(|c| !c.content_grant) {
            Some("a call-out provider needs the content grant it states")
        } else if self.callouts.iter().any(|c| {
            c.provider.timeout_ms == 0 || c.provider.timeout_ms > limits.callout_max_timeout_ms
        }) {
            Some("a call-out timeout is outside the allowed bound")
        } else {
            self.vendor_problem()
        };
        match problem {
            Some(why) => Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!("VPA instance `{}` is not valid: {why}.", self.instance_id),
                "Fix the VPA instances file.",
            )),
            None => Ok(()),
        }
    }

    fn vendor_problem(&self) -> Option<&'static str> {
        match &self.vendor {
            VpaVendor::AnthropicInferenceHooks { .. } => None,
            VpaVendor::CopilotStudio {
                allowed_issuers,
                allowed_audiences,
                allowed_appids,
                jwks_url,
                jwks_ttl_secs,
                jwks_min_refetch_secs,
                ..
            } => {
                if allowed_issuers.is_empty()
                    || allowed_audiences.is_empty()
                    || allowed_appids.is_empty()
                {
                    Some("a Copilot Studio instance needs issuers, audiences and app ids")
                } else if jwks_url.trim().is_empty() {
                    Some("jwks_url must be set")
                } else if *jwks_ttl_secs <= 0 || *jwks_min_refetch_secs <= 0 {
                    Some("the key cache times must be positive")
                } else {
                    None
                }
            }
        }
    }

    pub(crate) fn into_instance(self, limits: &ServerIntegrationsLimits) -> VpaInstance {
        let jwks = match &self.vendor {
            VpaVendor::CopilotStudio {
                jwks_url,
                jwks_ttl_secs,
                jwks_min_refetch_secs,
                ..
            } => Some(JwksCache::new(
                jwks_url.clone(),
                *jwks_ttl_secs,
                *jwks_min_refetch_secs,
                limits.jwks_max_keys,
            )),
            VpaVendor::AnthropicInferenceHooks { .. } => None,
        };
        VpaInstance {
            spec: self,
            tracker: VpaReplayAndEnvTracker::default(),
            jwks,
        }
    }
}

pub fn declared_instances_scoped(
    org: &grdr_ports::OrgId,
    filter_shared: bool,
) -> Result<Vec<VpaInstanceSpec>, CodedError> {
    let Some(path) = std::env::var_os(INSTANCES_FILE_ENV) else {
        return Ok(Vec::new());
    };
    let limits = &tuning()?.integrations;
    let text = read_trusted_file(Path::new(&path), limits.poller_sources_file_max_bytes)?;
    parse_instances_scoped(&text, limits, org, filter_shared)
}

pub fn declared_instance_orgs()
-> Result<std::collections::BTreeMap<String, grdr_ports::OrgId>, CodedError> {
    let Some(path) = std::env::var_os(INSTANCES_FILE_ENV) else {
        return Ok(std::collections::BTreeMap::new());
    };
    let limits = &tuning()?.integrations;
    let text = read_trusted_file(Path::new(&path), limits.poller_sources_file_max_bytes)?;
    let instances: Vec<VpaInstanceSpec> = serde_json::from_str(&text).map_err(|e| {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("The VPA instances file is not valid: {e}"),
            "Fix the VPA instances file.",
        )
    })?;
    instance_owners(
        instances
            .into_iter()
            .map(|spec| (spec.instance_id, spec.organisation_id)),
        "VPA instance",
    )
}

/// Maps each declared webhook instance to its organisation. An instance id declared twice
/// would route one organisation's webhooks to another, so it is refused anywhere in the file.
pub(crate) fn instance_owners(
    declared: impl IntoIterator<Item = (String, String)>,
    kind: &str,
) -> Result<std::collections::BTreeMap<String, grdr_ports::OrgId>, CodedError> {
    let mut owners = std::collections::BTreeMap::new();
    for (instance_id, organisation_id) in declared {
        let org = grdr_ports::OrgId::new(&organisation_id).map_err(|_| {
            CodedError::new(
                CODE_INVALID_INPUT,
                format!("{kind} `{instance_id}` names an invalid organisation."),
                "Set organisation_id to the organisation's org_ identifier.",
            )
        })?;
        if owners.insert(instance_id.clone(), org).is_some() {
            return Err(duplicate_instance(kind, &instance_id));
        }
    }
    Ok(owners)
}

pub(crate) fn duplicate_instance(kind: &str, instance_id: &str) -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        format!("{kind} `{instance_id}` is declared twice."),
        "Give each instance its own id across every organisation.",
    )
}

pub(crate) fn parse_instances_scoped(
    text: &str,
    limits: &ServerIntegrationsLimits,
    org: &grdr_ports::OrgId,
    filter_shared: bool,
) -> Result<Vec<VpaInstanceSpec>, CodedError> {
    let mut instances: Vec<VpaInstanceSpec> = serde_json::from_str(text).map_err(|e| {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("The VPA instances file is not valid: {e}"),
            "Fix the VPA instances file.",
        )
    })?;
    let mut seen = BTreeSet::new();
    for instance in &instances {
        if !seen.insert(instance.instance_id.clone()) {
            return Err(duplicate_instance("VPA instance", &instance.instance_id));
        }
    }
    if filter_shared {
        instances.retain(|spec| spec.organisation_id == org.as_str());
    }
    for instance in &instances {
        instance.validate(limits, org)?;
    }
    Ok(instances)
}
