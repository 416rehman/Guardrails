// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Support access records (design/21 section 8): operator staff reach one organisation's
//! metadata only through a time-limited grant that the organisation approved, or, when nobody in
//! the organisation can answer, that a second operator opened as break-glass. Grants belong to
//! the operator realm and are stored there, keyed by organisation (D-70).

use std::collections::BTreeMap;

use grdr_model::CodedError;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_POLICY_DENIED};
use grdr_proto::api::tenancy::SupportGrant;
use grdr_schema::limits::ServerOperatorLimits;
use grdr_strings::sanitize_untrusted_text;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::{AuthContext, OPERATOR_ADMIN_ID};
use crate::connect_error::ApiError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantKind {
    Support,
    BreakGlass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub by: String,
    pub at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub by: String,
    pub at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantLifecycle {
    /// Waiting for a decision until `until`; after that the request has lapsed.
    Pending {
        until: Timestamp,
    },
    Active(Approval),
    Denied(Decision),
    Withdrawn(Decision),
    Revoked {
        approval: Approval,
        ended: Decision,
    },
}

/// Reads of one kind under a grant, stored apart from the grant so reading never changes the
/// grant's version. Reads are written to the audit logs until one record lands (`recorded`);
/// later ones raise the count, so reading cannot push other records out of a log.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadTally {
    pub count: u32,
    pub first_at: Timestamp,
    pub last_at: Timestamp,
    pub recorded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportGrantRecord {
    pub id: String,
    pub org_id: String,
    pub kind: GrantKind,
    pub ticket_ref: String,
    pub reason: String,
    pub requested_by: String,
    pub requested_at: Timestamp,
    pub duration_hours: u32,
    pub lifecycle: GrantLifecycle,
    /// Filled from the grant's read tallies when it is loaded; never stored in the grant record.
    #[serde(skip)]
    pub reads: BTreeMap<String, ReadTally>,
}

/// What a caller asked for, after validation.
pub(crate) struct NewGrant {
    pub org_id: String,
    pub kind: GrantKind,
    pub ticket_ref: String,
    pub reason: String,
    pub duration_hours: u32,
}

impl GrantKind {
    pub(crate) fn parse(raw: &str) -> Result<Self, ApiError> {
        match raw.trim() {
            "support" => Ok(Self::Support),
            "break_glass" => Ok(Self::BreakGlass),
            _ => Err(invalid(
                "Support access kind must be `support` or `break_glass`.",
                "Ask for `support` access unless no one in the organisation can approve.",
            )),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Support => "support",
            Self::BreakGlass => "break_glass",
        }
    }

    pub(crate) fn audit_prefix(self) -> &'static str {
        match self {
            Self::Support => "support.access",
            Self::BreakGlass => "support.break_glass",
        }
    }
}

impl SupportGrantRecord {
    /// The grant's approval while it still gives access at `now`.
    pub(crate) fn live_approval(&self, now: Timestamp) -> Option<&Approval> {
        match &self.lifecycle {
            GrantLifecycle::Active(approval) if approval.expires_at > now => Some(approval),
            _ => None,
        }
    }

    /// Whether the request still waits for a decision at `now`.
    pub(crate) fn is_pending(&self, now: Timestamp) -> bool {
        matches!(self.lifecycle, GrantLifecycle::Pending { until } if until > now)
    }

    pub(crate) fn approver(&self) -> Option<&str> {
        match &self.lifecycle {
            GrantLifecycle::Active(approval) | GrantLifecycle::Revoked { approval, .. } => {
                Some(&approval.by)
            }
            _ => None,
        }
    }

    pub(crate) fn is_finished(&self, now: Timestamp) -> bool {
        !self.is_pending(now) && self.live_approval(now).is_none()
    }

    /// When the grant last changed state, or will: its decision, end or lapse.
    pub(crate) fn last_change(&self) -> Timestamp {
        match &self.lifecycle {
            GrantLifecycle::Pending { until } => *until,
            GrantLifecycle::Active(approval) => approval.expires_at,
            GrantLifecycle::Denied(decision) | GrantLifecycle::Withdrawn(decision) => decision.at,
            GrantLifecycle::Revoked { ended, .. } => ended.at,
        }
    }

    fn state(&self, now: Timestamp) -> &'static str {
        match &self.lifecycle {
            GrantLifecycle::Pending { until } if *until > now => "pending",
            GrantLifecycle::Pending { .. } => "lapsed",
            GrantLifecycle::Active(approval) if approval.expires_at > now => "active",
            GrantLifecycle::Active(_) => "expired",
            GrantLifecycle::Denied(_) => "denied",
            GrantLifecycle::Withdrawn(_) => "withdrawn",
            GrantLifecycle::Revoked { .. } => "revoked",
        }
    }

    pub(crate) fn to_proto(&self, now: Timestamp) -> SupportGrant {
        let (approval, ended) = match &self.lifecycle {
            GrantLifecycle::Pending { .. } => (None, None),
            GrantLifecycle::Active(approval) => (Some(approval), None),
            GrantLifecycle::Denied(ended) | GrantLifecycle::Withdrawn(ended) => (None, Some(ended)),
            GrantLifecycle::Revoked { approval, ended } => (Some(approval), Some(ended)),
        };
        let read_count = self
            .reads
            .values()
            .fold(0u32, |sum, tally| sum.saturating_add(tally.count));
        let last_read_at = self.reads.values().map(|tally| tally.last_at).max();
        SupportGrant {
            grant_id: self.id.clone(),
            org_id: self.org_id.clone(),
            kind: self.kind.as_str().into(),
            state: self.state(now).into(),
            ticket_ref: self.ticket_ref.clone(),
            reason: self.reason.clone(),
            requested_by: self.requested_by.clone(),
            requested_at: self.requested_at.to_string(),
            approved_by: approval.map(|a| a.by.clone()).unwrap_or_default(),
            approved_at: approval.map(|a| a.at.to_string()).unwrap_or_default(),
            expires_at: approval
                .map(|a| a.expires_at.to_string())
                .unwrap_or_default(),
            ended_by: ended.map(|e| e.by.clone()).unwrap_or_default(),
            ended_at: ended.map(|e| e.at.to_string()).unwrap_or_default(),
            duration_hours: self.duration_hours,
            read_count,
            last_read_at: last_read_at.map(|at| at.to_string()).unwrap_or_default(),
            ..Default::default()
        }
    }
}

/// Validates an operator's request against the deployment's support access limits.
pub(crate) fn validate_request(
    limits: &ServerOperatorLimits,
    served_org: &str,
    org_id: &str,
    kind: &str,
    ticket_ref: &str,
    reason: &str,
    duration_hours: u32,
) -> Result<NewGrant, ApiError> {
    let kind = GrantKind::parse(kind)?;
    let org_id = org_id.trim();
    if org_id != served_org {
        return Err(ApiError::from_coded(CodedError::new(
            CODE_NOT_FOUND,
            "No organisation with that id is served here.",
            "Copy the organisation id from the Organisations page.",
        )));
    }
    let ticket_ref = bounded_text(
        ticket_ref,
        limits.support_text_max_chars,
        "ticket reference",
    )?;
    let reason = bounded_text(reason, limits.support_text_max_chars, "reason")?;
    let duration_hours = match (kind, duration_hours) {
        (GrantKind::BreakGlass, 0) => limits.break_glass_hours,
        (GrantKind::BreakGlass, _) => {
            return Err(invalid(
                format!(
                    "Break-glass access always lasts {} hours.",
                    limits.break_glass_hours
                ),
                "Leave the duration empty for break-glass.",
            ));
        }
        (GrantKind::Support, 0) => limits.support_grant_default_hours,
        (GrantKind::Support, hours) if hours <= limits.support_grant_max_hours => hours,
        (GrantKind::Support, _) => {
            return Err(invalid(
                format!(
                    "Support access can last at most {} hours.",
                    limits.support_grant_max_hours
                ),
                "Ask for a shorter duration, then ask again if you need more time.",
            ));
        }
    };
    Ok(NewGrant {
        org_id: org_id.to_owned(),
        kind,
        ticket_ref,
        reason,
        duration_hours,
    })
}

fn bounded_text(raw: &str, max_chars: u32, field: &str) -> Result<String, ApiError> {
    let text = sanitize_untrusted_text(raw.trim());
    let max = usize::try_from(max_chars).unwrap_or(usize::MAX);
    if text.is_empty() {
        return Err(invalid(
            format!("A {field} is required."),
            format!("Enter the {field} the organisation will see."),
        ));
    }
    if text.chars().count() > max {
        return Err(invalid(
            format!("The {field} is longer than {max_chars} characters."),
            format!("Shorten the {field}."),
        ));
    }
    Ok(text)
}

/// Support access is attributed to a person: the shared operator token names no one.
pub(crate) fn require_named_operator(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.principal_id.eq_ignore_ascii_case(OPERATOR_ADMIN_ID) {
        return Err(denied(
            "Support access needs your own operator account; the shared operator token names no staff member.",
            "Sign in to the Operator Plane with your own account.",
        ));
    }
    Ok(())
}

pub(crate) fn add_hours(at: Timestamp, hours: u32) -> Result<Timestamp, ApiError> {
    at.checked_add(SignedDuration::from_hours(i64::from(hours)))
        .map_err(|_| {
            conflict(
                "The grant end time is out of range.",
                "Ask for a shorter duration.",
            )
        })
}

pub(crate) fn new_grant_id() -> String {
    format!("sgr_{}", Uuid::now_v7().simple())
}

pub(crate) fn invalid(message: impl Into<String>, fix: impl Into<String>) -> ApiError {
    ApiError::from_coded(CodedError::new(CODE_INVALID_INPUT, message, fix))
}

pub(crate) fn conflict(message: impl Into<String>, fix: impl Into<String>) -> ApiError {
    ApiError::from_coded(CodedError::new(CODE_CONFLICT, message, fix))
}

pub(crate) fn denied(message: impl Into<String>, fix: impl Into<String>) -> ApiError {
    ApiError::from_coded(CodedError::new(CODE_POLICY_DENIED, message, fix))
}

pub(crate) fn not_found() -> ApiError {
    ApiError::from_coded(CodedError::new(
        CODE_NOT_FOUND,
        "No support grant with that id.",
        "Reload the support access list.",
    ))
}
