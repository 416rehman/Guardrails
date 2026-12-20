// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Builds schema-validated Cedar 4.x Requests, uncertainty sets, and derived `data.flow` checks.

use std::collections::{BTreeMap, BTreeSet};

use cedar_policy::{Entities, Request};
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, BoundaryObserver, ControlPoint, Grant, IdentityMode,
    InstallProfile, McpAttemptFacts, Mode, PolicyPack, ProvenanceSource,
};
pub use grdr_model::{ActorKind, SessionFreezeState};
use jiff::Timestamp;

use super::PolicyError;
use super::compiler::{CompiledRuleMeta, runtime_schema};
use super::entities::{build_entities, entity_uid, req_err};
use super::request_ctx::{build_context, non_empty_or, populate_uncertainty};
use super::request_effects::{EffectRequest, attempt_effects, build_effect_requests};
use super::signals::extract_cedar_signals;
use crate::analyze::pack_lists::default_signal_pattern_catalog;
use crate::analyze::{classify_target, normalize_attempt_target};
use crate::session::SessionRuleState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContextField {
    SessionLabels,
    CommandClasses,
    PathWorkspace,
    RecursiveFlag,
    EndpointPort,
    HttpClasses,
    CloudMeta,
    LlmTenant,
    McpServerPin,
    McpToolPin,
    McpWriteCapable,
    McpArgs,
    ChildAgentMeta,
    ConfigClasses,
    UserIdentity,
    TargetClasses,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CredUseMode {
    #[default]
    Inject,
    Release,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssuranceHints {
    pub visibility: u8,
    pub control: u8,
    pub tamper: u8,
    pub fail_closed: bool,
}

// grdr:allow-s4 orthogonal Cedar Skill entity attributes matching v1alpha1.cedarschema
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillRequestMeta {
    pub id: String,
    pub kind: String,
    pub digest_pinned: bool,
    pub has_scripts: bool,
    pub requests_broad_tools: bool,
    pub bidi_obfuscation: bool,
    pub classes: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct McpRequestHints {
    pub server_pinned: Option<bool>,
    pub tool_pinned: Option<bool>,
    pub args_extracted: bool,
    pub read_only_hint: Option<bool>,
}

/// The MCP server behind an attempt as policy sees it: the broker's mediated facts when it
/// sent them, otherwise what the host put in `RequestBuildOptions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EffectiveMcp {
    pub server_id: String,
    pub transport: String,
    pub server_approved: Option<bool>,
    pub tool_approved: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerificationHints {
    pub llm_tenant_verified: bool,
    pub cloud_verified: bool,
}

// grdr:allow-s4 orthogonal Cedar request build inputs matching v1alpha1.cedarschema
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestBuildOptions {
    pub identity_mode: IdentityMode,
    pub host_profile: InstallProfile,
    pub actor_kind: ActorKind,
    pub agent_capable_host: bool,
    pub attribution_grade: ApprovalGrade,
    pub min_attribution_grade: ApprovalGrade,
    pub os_name: String,
    pub org_id: String,
    pub group_id: String,
    pub department: String,
    pub user_risk_tier: String,
    pub agent_tier: String,
    pub session_depth: i64,
    pub session_contained: bool,
    pub session_containment: String,
    pub session_freeze: SessionFreezeState,
    pub label_epoch: u64,
    pub child_depth: i64,
    pub child_contained: bool,
    pub child_tier: String,
    pub child_classes: BTreeSet<String>,
    pub cred_mode: CredUseMode,
    pub assurance: Option<AssuranceHints>,
    pub observer: BoundaryObserver,
    pub parsed_port: Option<i64>,
    pub mcp_transport: String,
    pub mcp_server_id: String,
    pub mcp_hints: McpRequestHints,
    pub verification: VerificationHints,
    pub extra_absent: BTreeSet<ContextField>,
    pub extra_pending: BTreeSet<ContextField>,
    pub skill_meta: Option<SkillRequestMeta>,
    /// When set, the caller admits and consumes the grants after the final verdict.
    pub eligible_grant_ids: Option<BTreeSet<String>>,
    /// Client-claimed session identifier recorded separately from the state key.
    pub claimed_session_id: Option<String>,
    /// Observed process-tree root session identifier recorded on the receipt.
    pub root_session_id: Option<String>,
    /// Immediate parent session identifier when observed inside a child process tree.
    pub parent_session_id: Option<String>,
    /// Ordered root-to-leaf ancestor session identifiers for multi-hop lineage inheritance.
    pub ancestor_session_ids: Vec<String>,
    /// Optional principal/logon isolation prefix applied to engine session-state lookup keys.
    pub state_scope_prefix: Option<String>,
    /// Optional outbound payload bytes verified against `DigestDeclassificationGrant`.
    pub egress_payload: Option<Vec<u8>>,
    /// Optional content SHA-256 digest for written/read file label lookup and tracking.
    pub content_sha256: Option<String>,
    /// Additional deterministic enforcing labels resolved outside `session_state` (for example shared written files).
    pub extra_session_labels: BTreeSet<String>,
}

#[derive(Debug)]
pub struct CedarRequest {
    pub request: Request,
    pub entities: Entities,
    pub request_without_grants: Option<Request>,
    pub data_flow_request_without_grants: Option<Request>,
    pub lifted_grant_by_rule_id: BTreeMap<String, String>,
    pub data_flow_request: Option<Request>,
    pub effect_requests: Vec<EffectRequest>,
    pub absent: BTreeSet<ContextField>,
    pub pending: BTreeSet<ContextField>,
    pub principal_is_process: bool,
    pub command_status: grdr_model::CommandParseStatus,
}

/// A request derived from the primary one, with the entities it is judged against.
pub(crate) struct DerivedRef<'a> {
    pub(crate) action_class: ActionClass,
    pub(crate) request: &'a Request,
    pub(crate) request_without_grants: Option<&'a Request>,
    pub(crate) entities: &'a Entities,
}

impl CedarRequest {
    /// The derived data flow request and one request per file effect.
    pub(crate) fn derived(&self) -> impl Iterator<Item = DerivedRef<'_>> {
        let data_flow = self.data_flow_request.as_ref().map(|request| DerivedRef {
            action_class: ActionClass::DataFlow,
            request,
            request_without_grants: self.data_flow_request_without_grants.as_ref(),
            entities: &self.entities,
        });
        data_flow
            .into_iter()
            .chain(self.effect_requests.iter().map(|effect| DerivedRef {
                action_class: effect.action_class,
                request: &effect.request,
                request_without_grants: effect.request_without_grants.as_ref(),
                entities: &effect.entities,
            }))
    }

    pub(crate) fn derived_classes(&self) -> Vec<ActionClass> {
        self.derived().map(|d| d.action_class).collect()
    }
}

impl Default for RequestBuildOptions {
    fn default() -> Self {
        Self {
            identity_mode: IdentityMode::Named,
            host_profile: InstallProfile::User,
            actor_kind: ActorKind::Agent,
            agent_capable_host: true,
            attribution_grade: ApprovalGrade::G2,
            min_attribution_grade: ApprovalGrade::G1,
            os_name: "unknown".into(),
            org_id: "default".into(),
            group_id: "default".into(),
            department: "engineering".into(),
            user_risk_tier: "standard".into(),
            agent_tier: "A".into(),
            session_depth: 0,
            session_contained: false,
            session_containment: "none".into(),
            session_freeze: SessionFreezeState::Active,
            label_epoch: 0,
            child_depth: 1,
            child_contained: false,
            child_tier: "A".into(),
            child_classes: BTreeSet::new(),
            cred_mode: CredUseMode::Inject,
            assurance: None,
            observer: BoundaryObserver::None,
            parsed_port: None,
            mcp_transport: "stdio".into(),
            mcp_server_id: "default".into(),
            mcp_hints: McpRequestHints::default(),
            verification: VerificationHints::default(),
            extra_absent: BTreeSet::new(),
            extra_pending: BTreeSet::new(),
            skill_meta: None,
            eligible_grant_ids: None,
            claimed_session_id: None,
            root_session_id: None,
            parent_session_id: None,
            ancestor_session_ids: Vec::new(),
            state_scope_prefix: None,
            egress_payload: None,
            content_sha256: None,
            extra_session_labels: BTreeSet::new(),
        }
    }
}

impl RequestBuildOptions {
    /// Resolves whether cloud tenant/account headers are verified, trusting explicit
    /// proxy-mediated attributes over empty defaults.
    #[must_use]
    pub fn effective_cloud_verified(&self, attempt: &ActionAttempt) -> bool {
        proxy_bool_attribute(attempt, "cloud.verified").unwrap_or(self.verification.cloud_verified)
    }

    /// Resolves the MCP server identity, transport and approval, trusting the facts of a
    /// broker-mediated attempt over the host defaults. A caller that is not the mediating
    /// broker cannot assert approval: its attempt falls back to the host's options.
    #[must_use]
    pub(crate) fn effective_mcp(&self, attempt: &ActionAttempt) -> EffectiveMcp {
        match mediated_mcp_facts(attempt) {
            Some(facts) => EffectiveMcp {
                server_id: facts.server_id,
                transport: facts.transport.as_str().to_owned(),
                server_approved: Some(facts.server_approved),
                tool_approved: Some(facts.tool_approved),
            },
            None => EffectiveMcp {
                server_id: non_empty_or(&self.mcp_server_id, "default").to_owned(),
                transport: non_empty_or(&self.mcp_transport, "stdio").to_owned(),
                server_approved: self.mcp_hints.server_pinned,
                tool_approved: self.mcp_hints.tool_pinned,
            },
        }
    }

    /// Resolves whether LLM or SaaS tenant restriction headers are verified, trusting
    /// explicit proxy-mediated attributes over empty defaults.
    #[must_use]
    pub fn effective_llm_tenant_verified(&self, attempt: &ActionAttempt) -> bool {
        proxy_bool_attribute(attempt, "tenant.verified")
            .unwrap_or(self.verification.llm_tenant_verified)
    }

    #[must_use]
    pub fn scoped_session_key<'a>(&self, session_id: &'a str) -> std::borrow::Cow<'a, str> {
        match self.state_scope_prefix.as_deref() {
            Some(prefix) if !prefix.is_empty() => {
                std::borrow::Cow::Owned(format!("scope:{prefix}:{session_id}"))
            }
            _ => std::borrow::Cow::Borrowed(session_id),
        }
    }
}

fn mediated_mcp_facts(attempt: &ActionAttempt) -> Option<McpAttemptFacts> {
    if attempt.control_point != ControlPoint::McpBroker
        || attempt.provenance != ProvenanceSource::Mediated
    {
        return None;
    }
    McpAttemptFacts::read(&attempt.attributes)
}

fn proxy_bool_attribute(attempt: &ActionAttempt, key: &str) -> Option<bool> {
    if attempt.control_point != ControlPoint::Proxy
        || attempt.provenance != ProvenanceSource::Mediated
    {
        return None;
    }
    match attempt.attributes.get(key).map(String::as_str) {
        Some("true") => Some(true),
        Some("false") => Some(false),
        _ => None,
    }
}

pub(crate) fn build_cedar_request(
    attempt: &ActionAttempt,
    packs: &[PolicyPack],
    active_rules: &[CompiledRuleMeta],
    grants: &[Grant],
    session_state: Option<&SessionRuleState>,
    now: Timestamp,
) -> Result<CedarRequest, PolicyError> {
    build_cedar_request_with_options(
        attempt,
        packs,
        active_rules,
        grants,
        session_state,
        &RequestBuildOptions::default(),
        now,
    )
}

pub fn build_cedar_request_with_options(
    attempt: &ActionAttempt,
    packs: &[PolicyPack],
    active_rules: &[CompiledRuleMeta],
    grants: &[Grant],
    session_state: Option<&SessionRuleState>,
    opts: &RequestBuildOptions,
    now: Timestamp,
) -> Result<CedarRequest, PolicyError> {
    let schema = runtime_schema()?;
    let analysis = classify_target(attempt.action_class, &attempt.target);
    let signals = extract_cedar_signals(attempt, &analysis, packs, opts)?;

    let (granted_rule_ids, lifted_grant_by_rule_id) = collect_matching_grants(
        attempt,
        active_rules,
        grants,
        opts.eligible_grant_ids.as_ref(),
        now,
    );

    let mut absent = opts.extra_absent.clone();
    let mut pending = opts.extra_pending.clone();
    populate_uncertainty(
        attempt,
        analysis.command_status,
        &signals,
        opts,
        &mut absent,
        &mut pending,
    );

    let graph = build_entities(attempt, &signals, opts)?;
    let action_uid = entity_uid("Grdr::Action", attempt.action_class.as_str())?;
    let principal_uid = if graph.principal_is_process {
        graph.process_uid.clone()
    } else {
        graph.session_uid.clone()
    };

    let ctx_grants = build_context(
        attempt,
        analysis.command_status,
        &signals,
        session_state,
        &granted_rule_ids,
        opts,
        attempt.action_class,
    )?;
    let request = Request::new(
        principal_uid.clone(),
        action_uid.clone(),
        graph.resource_uid.clone(),
        ctx_grants,
        Some(schema),
    )
    .map_err(req_err)?;

    let request_without_grants = if granted_rule_ids.is_empty() {
        None
    } else {
        let empty = BTreeSet::new();
        let ctx_none = build_context(
            attempt,
            analysis.command_status,
            &signals,
            session_state,
            &empty,
            opts,
            attempt.action_class,
        )?;
        Some(
            Request::new(
                principal_uid,
                action_uid,
                graph.resource_uid,
                ctx_none,
                Some(schema),
            )
            .map_err(req_err)?,
        )
    };

    let effects = attempt_effects(attempt, &analysis);
    let effect_requests = build_effect_requests(
        attempt,
        &effects,
        packs,
        session_state,
        &granted_rule_ids,
        opts,
        schema,
    )?;

    let signal_cat =
        default_signal_pattern_catalog().map_err(|detail| PolicyError::RequestBuildFailed {
            detail: detail.to_owned(),
        })?;
    let has_data_flow = attempt.action_class != ActionClass::DataFlow
        && signals
            .sink_classes
            .iter()
            .any(|c| signal_cat.sink_classes.iter().any(|s| s == c));
    let (data_flow_request, data_flow_request_without_grants) = if has_data_flow {
        let df_action = entity_uid("Grdr::Action", ActionClass::DataFlow.as_str())?;
        let df_ctx = build_context(
            attempt,
            analysis.command_status,
            &signals,
            session_state,
            &granted_rule_ids,
            opts,
            ActionClass::DataFlow,
        )?;
        let df_req = Request::new(
            graph.session_uid.clone(),
            df_action.clone(),
            graph.sink_uid.clone(),
            df_ctx,
            Some(schema),
        )
        .map_err(req_err)?;
        let df_no_grants = if granted_rule_ids.is_empty() {
            None
        } else {
            let empty = BTreeSet::new();
            let df_ctx_none = build_context(
                attempt,
                analysis.command_status,
                &signals,
                session_state,
                &empty,
                opts,
                ActionClass::DataFlow,
            )?;
            Some(
                Request::new(
                    graph.session_uid,
                    df_action,
                    graph.sink_uid,
                    df_ctx_none,
                    Some(schema),
                )
                .map_err(req_err)?,
            )
        };
        (Some(df_req), df_no_grants)
    } else {
        (None, None)
    };

    Ok(CedarRequest {
        request,
        entities: graph.entities,
        request_without_grants,
        data_flow_request_without_grants,
        lifted_grant_by_rule_id,
        data_flow_request,
        effect_requests,
        absent,
        pending,
        principal_is_process: graph.principal_is_process,
        command_status: analysis.command_status,
    })
}

fn collect_matching_grants(
    attempt: &ActionAttempt,
    active_rules: &[CompiledRuleMeta],
    grants: &[Grant],
    eligible_grant_ids: Option<&BTreeSet<String>>,
    now: Timestamp,
) -> (BTreeSet<String>, BTreeMap<String, String>) {
    let normalized_target = if matches!(
        attempt.action_class,
        ActionClass::FileRead
            | ActionClass::FileWrite
            | ActionClass::FileDelete
            | ActionClass::ConfigChange
    ) {
        String::new()
    } else {
        normalize_attempt_target(attempt.action_class, &attempt.target).0
    };
    let match_target = if normalized_target.is_empty() {
        &attempt.target
    } else {
        &normalized_target
    };

    let mut granted_rule_ids = BTreeSet::new();
    let mut lifted = BTreeMap::new();
    for rule_meta in active_rules {
        if !matches!(rule_meta.mode, Mode::Ask | Mode::Block) {
            continue;
        }
        if let Some(grant) = grants.iter().find(|g| {
            g.rule_id == rule_meta.rule_id
                && eligible_grant_ids.is_none_or(|ids| ids.contains(&g.grant_id))
                && grant_satisfies_rule(rule_meta, g)
                && g.matches_with_normalized_target(attempt, match_target, now)
        }) {
            granted_rule_ids.insert(rule_meta.rule_id.clone());
            lifted.insert(rule_meta.rule_id.clone(), grant.grant_id.clone());
        }
    }
    (granted_rule_ids, lifted)
}

fn grant_satisfies_rule(rule: &CompiledRuleMeta, grant: &Grant) -> bool {
    if rule.is_final || grant.grade < rule.min_grade {
        return false;
    }
    if rule.mode == Mode::Block
        && (grant.grade < ApprovalGrade::G1 || !grant.has_exception_approver())
    {
        return false;
    }
    rule.approver == "self"
        || grant
            .approver_kind()
            .is_some_and(|kind| kind.eq_ignore_ascii_case(&rule.approver))
}
