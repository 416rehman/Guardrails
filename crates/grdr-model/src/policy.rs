// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

pub use crate::trace::{ActionAttempt, ProvenanceSource, SecondaryAction, SpanKind, Workload};

use crate::domain::{
    ActionClass, ApprovalGrade, ApprovalState, ControlPoint, FindingClass, FindingLifecycle,
    FindingSeverity, GrantScope, Mode, SessionLabel, Verdict,
};

pub use crate::policy_audit::{AuditEntry, PolicyAuditChange, PolicyAuditSource};

pub const APPROVAL_STREAK_LIMIT: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMatch {
    pub action_classes: Vec<ActionClass>,
    pub target_prefixes: Vec<String>,
    pub target_contains: Vec<String>,
    pub agents: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub id: String,
    pub title: String,
    pub description: String,
    pub mode: Mode,
    pub min_grade: ApprovalGrade,
    pub enabled: bool,
    pub locked: bool,
    pub matcher: RuleMatch,
    pub hits: u64,
    pub would_ask_hits: u64,
    pub would_block_hits: u64,
    pub reason_template: String,
    #[serde(default)]
    pub cedar: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPack {
    pub id: String,
    pub name: String,
    pub description: String,
    pub version: String,
    pub channel: String,
    pub rules: Vec<PolicyRule>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub declared_reads: BTreeSet<String>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

pub const RESERVED_BASE_PACK_ID: &str = "grdr.base";
pub const RESERVED_ESSENTIALS_PACK_IDS: &[&str] =
    &["pack-essentials-slice0", "grdr.essentials", "essentials"];
pub const RESERVED_LOCAL_RULE_PREFIXES: &[&str] = &[
    "essentials.",
    "grdr.",
    "mcp.",
    "base.",
    "floor.",
    "policy.",
    "system.",
];

#[must_use]
pub fn is_reserved_policy_pack_id(pack_id: &str) -> bool {
    let lower = pack_id.trim().to_ascii_lowercase();
    lower == RESERVED_BASE_PACK_ID || RESERVED_ESSENTIALS_PACK_IDS.iter().any(|id| *id == lower)
}

#[must_use]
pub fn is_reserved_local_rule_id(rule_id: &str) -> bool {
    let lower = rule_id.trim().to_ascii_lowercase();
    RESERVED_LOCAL_RULE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionReceipt {
    pub receipt_id: String,
    pub attempt_id: String,
    pub session_id: String,
    pub device_id: String,
    pub agent_name: String,
    pub action_class: ActionClass,
    pub control_point: ControlPoint,
    pub target: String,
    pub verdict: Verdict,
    pub would_be: Option<Verdict>,
    pub rule_id: Option<String>,
    pub pack_id: Option<String>,
    pub mode_applied: Option<Mode>,
    pub grant_id: Option<String>,
    pub reason: String,
    pub next_step: String,
    pub receipt_digest: String,
    pub decided_at: Timestamp,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub signature_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub grant_id: String,
    pub rule_id: String,
    pub session_id: String,
    pub device_id: String,
    pub action_class: ActionClass,
    pub target_pattern: String,
    pub scope: GrantScope,
    pub grade: ApprovalGrade,
    pub granted_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub remaining_uses: Option<u32>,
    pub note: String,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: String,
    pub receipt_id: String,
    pub session_id: String,
    pub device_id: String,
    pub device_name: String,
    pub agent_name: String,
    pub action_class: ActionClass,
    pub target: String,
    pub rule_id: String,
    pub rule_title: String,
    pub required_grade: ApprovalGrade,
    pub reason: String,
    pub requested_at: Timestamp,
    pub state: ApprovalState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalApproval {
    pub request: ApprovalRequest,
    pub action_digest: String,
    pub retry_token: String,
    pub binding_code: String,
    pub click_approval: LocalClickApproval,
    #[serde(default)]
    pub requested_by: RequesterContainment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequesterContainment {
    #[default]
    Standard,
    Contained,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalClickApproval {
    RequiresUserPresence,
    RequiresHigherGrade,
    RequiresPolicyDecision,
    IncompleteTarget,
    SessionFrozen,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub session_id: String,
    pub device_id: String,
    pub device_name: String,
    pub agent_name: String,
    pub class: FindingClass,
    #[serde(default)]
    pub finding_class_other: Option<String>,
    pub severity: FindingSeverity,
    pub lifecycle: FindingLifecycle,
    pub rule_id: Option<String>,
    pub title: String,
    pub summary: String,
    pub target: String,
    pub detected_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub session_id: String,
    pub device_id: String,
    pub device_name: String,
    pub agent_name: String,
    pub title: String,
    pub summary: String,
    pub severity: FindingSeverity,
    pub lifecycle: FindingLifecycle,
    pub finding_ids: Vec<String>,
    pub finding_count: usize,
    pub labels: Vec<SessionLabel>,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaySample {
    pub attempt_id: String,
    pub session_id: String,
    pub agent_name: String,
    pub action_class: ActionClass,
    pub target: String,
    pub current_verdict: Verdict,
    pub candidate_verdict: Verdict,
    pub timestamp: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaySummary {
    pub rule_id: String,
    pub candidate_mode: Mode,
    pub window_label: String,
    pub total_scanned: u64,
    pub matched: u64,
    pub would_ask: u64,
    pub would_block: u64,
    pub not_matched: u64,
    pub samples: Vec<ReplaySample>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledFloorRule {
    pub rule_id: String,
    pub action_classes: Vec<ActionClass>,
    pub target_prefixes: Vec<String>,
    pub target_contains: Vec<String>,
    pub agents: Vec<String>,
    pub verdict: Verdict,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledFloorTable {
    pub version: u32,
    pub compiled_at: Timestamp,
    pub rules: Vec<CompiledFloorRule>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputValidity {
    Valid,
    Malformed,
    EvalError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureDisposition {
    Open,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldCapability {
    NoHold,
    CanHold { deadline_ms: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutedVerb {
    Allow,
    Deny,
    DenyWithRetryToken,
    Hold,
    Modify,
    ObserveOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictDiscriminant {
    Allow,
    Modify,
    StepUp,
    Defer,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMutability {
    Liftable,
    Final,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemedyCapability {
    Plain,
    ModifyTransform,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LossBehaviour {
    AllowOnLoss,
    FailClosed,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelockAllowance {
    Unavailable,
    DisclosedTimeLock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryObserver {
    None,
    ScopedBoundary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationSupport {
    Unsupported,
    Supported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPointCaps {
    pub verbs: BTreeSet<VerdictDiscriminant>,
    pub hold: HoldCapability,
    pub failure_mode: FailureDisposition,
    pub snapshot: ObligationSupport,
    pub modify: ObligationSupport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeterminingForbid {
    pub rule_id: String,
    pub mode: Mode,
    pub min_grade: ApprovalGrade,
    pub mutability: RuleMutability,
    pub remedy: RemedyCapability,
    pub on_loss: LossBehaviour,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRuleRef {
    pub rule_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotEvaluableRuleRef {
    pub rule_id: String,
    pub on_loss: LossBehaviour,
    pub grant_lifted: ObligationSupport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeriveInput {
    pub validity: InputValidity,
    pub modify_attempts: u8,
    pub device_max_grade: ApprovalGrade,
    pub timelock: TimelockAllowance,
    pub base_permit: ObligationSupport,
    pub observer: BoundaryObserver,
    pub snapshot_required: ObligationSupport,
    pub control_snapshot: ObligationSupport,
    pub control_modify: ObligationSupport,
    pub determining_forbids: Vec<DeterminingForbid>,
    pub pending_rules: Vec<PendingRuleRef>,
    pub not_evaluable_rules: Vec<NotEvaluableRuleRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerKind {
    Provider,
    Org,
    Group,
    Device,
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerLock {
    Default,
    Locked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerModeSetting {
    pub mode: Mode,
    pub lock: LayerLock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangePolarity {
    Unchanged,
    Narrowing,
    Widening,
}

impl Grant {
    pub const LOCAL_APPROVAL_PREFIX: &str = "apr-";

    /// Returns the issuer's role claim. Verify the grant signature before trusting the claim.
    pub fn approver_kind(&self) -> Option<&str> {
        let role = self.note.trim().strip_prefix("approver:")?.trim_start();
        let role = role
            .split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ';' | '['))
            .next()?;
        (!role.is_empty()).then_some(role)
    }

    pub fn has_exception_approver(&self) -> bool {
        self.approver_kind().is_some_and(|role| {
            ["sponsor", "admin", "quorum"]
                .iter()
                .any(|eligible| role.eq_ignore_ascii_case(eligible))
        })
    }

    pub fn is_active(&self, now: Timestamp) -> bool {
        let uses_ok = match self.scope {
            GrantScope::Once => self.remaining_uses.is_some_and(|uses| uses > 0),
            GrantScope::OneHour => {
                self.expires_at.is_some() && !self.remaining_uses.is_some_and(|uses| uses == 0)
            }
            GrantScope::Session => !self.remaining_uses.is_some_and(|uses| uses == 0),
        };
        uses_ok && self.granted_at <= now && !self.expires_at.is_some_and(|exp| exp <= now)
    }

    pub fn consume_use(&mut self) {
        if self.scope == GrantScope::Once {
            self.remaining_uses = Some(0);
        } else if let Some(uses) = self.remaining_uses.as_mut() {
            *uses = uses.saturating_sub(1);
        }
    }

    pub fn matches(&self, attempt: &ActionAttempt, now: Timestamp) -> bool {
        self.matches_with_normalized_target(attempt, &attempt.target, now)
    }

    pub fn matches_with_normalized_target(
        &self,
        attempt: &ActionAttempt,
        normalized_target: &str,
        now: Timestamp,
    ) -> bool {
        let session_ok = !matches!(self.scope, GrantScope::Once | GrantScope::Session)
            || self.session_id == attempt.session_id;
        self.is_active(now)
            && self.action_class == attempt.action_class
            && (self.device_id == "*"
                || (!attempt.device_id.is_empty() && self.device_id == attempt.device_id))
            && session_ok
            && if self.target_pattern.starts_with("sha256:") {
                self.target_pattern == crate::receipt_target_fingerprint(&attempt.target)
            } else {
                crate::eval::target_pattern_matches(
                    self.action_class,
                    &self.target_pattern,
                    normalized_target,
                )
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ControlPoint;

    fn sample_attempt(session_id: &str, device_id: &str, target: &str) -> ActionAttempt {
        ActionAttempt {
            id: "att-1".into(),
            session_id: session_id.into(),
            device_id: device_id.into(),
            device_name: "workstation".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: target.into(),
            summary: target.into(),
            timestamp: Timestamp::from_second(1_700_000_000).unwrap(),
            ..Default::default()
        }
    }

    fn sample_grant(
        scope: GrantScope,
        target_pattern: &str,
        remaining_uses: Option<u32>,
        expires_at: Option<Timestamp>,
    ) -> Grant {
        Grant {
            grant_id: "grn_test".into(),
            rule_id: "essentials.credential-stores".into(),
            session_id: "sess-1".into(),
            device_id: "dev-1".into(),
            action_class: ActionClass::FileRead,
            target_pattern: target_pattern.into(),
            scope,
            grade: ApprovalGrade::G1,
            granted_at: Timestamp::from_second(1_700_000_000).unwrap(),
            expires_at,
            remaining_uses,
            note: "test".into(),
            key_id: None,
            signature: None,
        }
    }

    #[test]
    fn once_grant_binds_device_and_session_and_consumes_use() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let mut grant = sample_grant(GrantScope::Once, "/home/dev/.ssh/id_rsa", Some(1), None);

        let same = sample_attempt("sess-1", "dev-1", "/home/dev/.ssh/id_rsa");
        let wrong_session = sample_attempt("sess-2", "dev-1", "/home/dev/.ssh/id_rsa");
        let wrong_device = sample_attempt("sess-1", "dev-2", "/home/dev/.ssh/id_rsa");

        assert!(grant.matches(&same, now));
        assert!(!grant.matches(&wrong_session, now));
        assert!(!grant.matches(&wrong_device, now));

        grant.consume_use();
        assert!(!grant.is_active(now));
        assert!(!grant.matches(&same, now));
    }

    #[test]
    fn one_hour_grant_crosses_sessions_on_same_device_until_expiry() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let exp = Timestamp::from_second(1_700_003_600).unwrap();
        let grant = sample_grant(
            GrantScope::OneHour,
            "/home/dev/.ssh/id_rsa",
            None,
            Some(exp),
        );

        let other_sess = sample_attempt("sess-2", "dev-1", "/home/dev/.ssh/id_rsa");
        let other_dev = sample_attempt("sess-2", "dev-2", "/home/dev/.ssh/id_rsa");

        assert!(grant.matches(&other_sess, now));
        assert!(!grant.matches(&other_dev, now));
        assert!(!grant.matches(&other_sess, exp));
    }

    #[test]
    fn target_pattern_enforces_path_boundaries() {
        use crate::eval::target_pattern_matches;
        assert!(target_pattern_matches(
            ActionClass::FileRead,
            "*",
            "/anything"
        ));
        assert!(target_pattern_matches(
            ActionClass::FileRead,
            "/home/dev/.ssh",
            "/home/dev/.ssh/id_rsa"
        ));
        assert!(target_pattern_matches(
            ActionClass::FileRead,
            "/home/dev/.ssh",
            r"\home\dev\.ssh\id_rsa"
        ));
        assert!(!target_pattern_matches(
            ActionClass::FileRead,
            "/home/dev/.ssh",
            "/home/dev/.ssh-other/id_rsa"
        ));
        assert!(!target_pattern_matches(
            ActionClass::FileRead,
            "/home/dev/.ssh",
            "/home/dev/.ssh/../.aws/credentials"
        ));
        assert!(!target_pattern_matches(
            ActionClass::FileRead,
            "/home/dev/.ssh",
            "/../../../../etc/shadow"
        ));
        assert!(!target_pattern_matches(
            ActionClass::FileRead,
            "etc",
            "~/../etc/shadow"
        ));
        assert!(!target_pattern_matches(
            ActionClass::FileRead,
            "etc",
            "C:/../etc/shadow"
        ));
        assert!(!target_pattern_matches(
            ActionClass::Exec,
            "rm -rf /tmp/build",
            "rm -rf /tmp/build/x && rm -rf /"
        ));
        assert!(target_pattern_matches(
            ActionClass::Exec,
            "rm -rf /tmp/build",
            "rm -rf /tmp/build"
        ));
        assert!(!target_pattern_matches(
            ActionClass::NetRequest,
            "https://evil.com",
            "https://evil.com.attacker.tld/x"
        ));
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let once_none = sample_grant(GrantScope::Once, "/home/dev/.ssh/id_rsa", None, None);
        assert!(!once_none.is_active(now));
    }
}
