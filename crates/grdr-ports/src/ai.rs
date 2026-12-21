// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Async `JudgeBackend` port (`docs/design/19-ai-and-ml.md`).

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use grdr_model::CodedError;

use crate::tenant::OrgId;

pub const CODE_AI_BACKEND_UNAVAILABLE: &str = "GRDR-AI-0001";
pub const CODE_AI_MALFORMED_RESPONSE: &str = "GRDR-AI-0002";
pub const CODE_AI_PERMISSIVE_REJECTED: &str = "GRDR-AI-0003";
pub const CODE_AI_TOKEN_BUDGET_EXCEEDED: &str = "GRDR-AI-0004";
pub const CODE_AI_COMMITMENT_FAILED: &str = "GRDR-AI-0005";
pub const CODE_AI_TIMEOUT: &str = "GRDR-AI-0006";
pub const CODE_AI_POLICY_DENIED: &str = "GRDR-AI-0007";
pub const CODE_AI_SETTING_INVALID: &str = "GRDR-AI-0008";
pub const CODE_AI_CONFORMANCE_FAILED: &str = "GRDR-AI-0009";

pub const ANTHROPIC_API_VERSION: &str = "2023-06-01";

/// Boxed future returned by [`JudgeBackend`] methods so backends work as trait objects without
/// adding an async-trait macro dependency.
pub type JudgeFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackendProtocol {
    OpenAiCompatible,
    Anthropic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResidencyClass {
    Local,
    CustomerCloud,
    PlatformCloud,
    External,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum JudgePurpose {
    #[serde(rename = "review.finder")]
    ReviewFinder,
    #[serde(rename = "review.verifier")]
    ReviewVerifier,
    #[serde(rename = "authoring")]
    Authoring,
    #[serde(rename = "explain")]
    Explain,
    #[serde(rename = "summarise")]
    Summarise,
    #[serde(rename = "skill.vet")]
    SkillVet,
    #[serde(rename = "content.injection")]
    ContentInjection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CouldNotLookCause {
    Timeout,
    Budget,
    BackendDown,
    Pending,
    Malformed,
    PolicyDenied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum JudgeAvailability {
    Available,
    CouldNotLook {
        cause: CouldNotLookCause,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JudgeErrorKind {
    Timeout,
    BudgetExceeded,
    BackendUnavailable,
    MalformedResponse,
    PermissiveRejected,
    PolicyDenied,
    InvalidRequest,
    Pending,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgeError {
    pub kind: JudgeErrorKind,
    pub error: CodedError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendInfo {
    pub adapter: String,
    pub protocol: BackendProtocol,
    pub endpoint_origin: String,
    pub pinned_model_revision: String,
    pub residency: ResidencyClass,
    pub context_window_tokens: u32,
    pub supports_json_schema: bool,
    pub supports_batch: bool,
    #[serde(default)]
    pub org_id: Option<OrgId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsageLedger {
    pub provider: String,
    pub model_id: String,
    pub purpose: JudgePurpose,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub recorded_at_ms: i64,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub ancestor_ids: Vec<String>,
    #[serde(default)]
    pub prompt_includes_cached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgeRequest {
    pub job_id: String,
    pub purpose: JudgePurpose,
    pub model_id: String,
    pub policy_prefix: String,
    pub framed_records: String,
    pub max_output_tokens: u32,
    pub timeout_ms: u32,
    pub temperature_milli: u16,
    #[serde(default)]
    pub seed: Option<u64>,
    pub json_schema_name: String,
    pub json_schema: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgeResponse {
    pub raw_json_bytes: Vec<u8>,
    pub reported_model: String,
    pub stop_reason: String,
    pub latency_ms: u64,
    pub usage: TokenUsageLedger,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchHandle {
    pub id: String,
    pub protocol: BackendProtocol,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchState {
    Pending {
        completed: u32,
        total: u32,
    },
    Completed {
        responses: Vec<Result<JudgeResponse, JudgeError>>,
    },
    Failed {
        error: JudgeError,
    },
}

/// Transport-only port for server-side judge back ends. Implementations hold no allow authority
/// and never run on endpoints.
pub trait JudgeBackend: Send + Sync {
    fn describe(&self) -> BackendInfo;
    fn complete(&self, req: JudgeRequest) -> JudgeFuture<'_, Result<JudgeResponse, JudgeError>>;
    fn submit_batch(
        &self,
        reqs: Vec<JudgeRequest>,
    ) -> JudgeFuture<'_, Result<BatchHandle, JudgeError>>;
    fn poll_batch(&self, handle: &BatchHandle) -> JudgeFuture<'_, Result<BatchState, JudgeError>>;
}

impl JudgePurpose {
    pub const ALL: &'static [Self] = &[
        Self::ReviewFinder,
        Self::ReviewVerifier,
        Self::Authoring,
        Self::Explain,
        Self::Summarise,
        Self::SkillVet,
        Self::ContentInjection,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReviewFinder => "review.finder",
            Self::ReviewVerifier => "review.verifier",
            Self::Authoring => "authoring",
            Self::Explain => "explain",
            Self::Summarise => "summarise",
            Self::SkillVet => "skill.vet",
            Self::ContentInjection => "content.injection",
        }
    }

    #[must_use]
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw {
            "review.finder" => Some(Self::ReviewFinder),
            "review.verifier" => Some(Self::ReviewVerifier),
            "authoring" => Some(Self::Authoring),
            "explain" => Some(Self::Explain),
            "summarise" => Some(Self::Summarise),
            "skill.vet" => Some(Self::SkillVet),
            "content.injection" => Some(Self::ContentInjection),
            _ => None,
        }
    }
}

impl CouldNotLookCause {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Budget => "budget",
            Self::BackendDown => "backend_down",
            Self::Pending => "pending",
            Self::Malformed => "malformed",
            Self::PolicyDenied => "policy_denied",
        }
    }

    #[must_use]
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw {
            "timeout" => Some(Self::Timeout),
            "budget" => Some(Self::Budget),
            "backend_down" => Some(Self::BackendDown),
            "pending" => Some(Self::Pending),
            "malformed" => Some(Self::Malformed),
            "policy_denied" => Some(Self::PolicyDenied),
            _ => None,
        }
    }
}

impl JudgeError {
    pub fn new(
        kind: JudgeErrorKind,
        code: &'static str,
        msg: impl Into<String>,
        fix: &str,
    ) -> Self {
        Self {
            kind,
            error: CodedError::new(code, msg, fix),
        }
    }

    pub fn timeout(msg: impl Into<String>) -> Self {
        Self::new(
            JudgeErrorKind::Timeout,
            CODE_AI_TIMEOUT,
            msg,
            "Collapse timed-out judge evaluation to could_not_look (Ask).",
        )
    }

    pub fn budget(msg: impl Into<String>) -> Self {
        Self::new(
            JudgeErrorKind::BudgetExceeded,
            CODE_AI_TOKEN_BUDGET_EXCEEDED,
            msg,
            "Raise the organisation token budget or wait for the next budget window.",
        )
    }

    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self::new(
            JudgeErrorKind::BackendUnavailable,
            CODE_AI_BACKEND_UNAVAILABLE,
            msg,
            "Check judge backend health and treat this evaluation as could_not_look (Ask).",
        )
    }

    pub fn malformed(msg: impl Into<String>) -> Self {
        Self::new(
            JudgeErrorKind::MalformedResponse,
            CODE_AI_MALFORMED_RESPONSE,
            msg,
            "Collapse malformed judge output to could_not_look (Ask).",
        )
    }

    pub fn permissive(msg: impl Into<String>) -> Self {
        Self::new(
            JudgeErrorKind::PermissiveRejected,
            CODE_AI_PERMISSIVE_REJECTED,
            msg,
            "Models may only return restrict-only closed advisory actions.",
        )
    }

    pub fn policy_denied(msg: impl Into<String>) -> Self {
        Self::new(
            JudgeErrorKind::PolicyDenied,
            CODE_AI_POLICY_DENIED,
            msg,
            "Configure an HTTPS endpoint without redirects and matching host/port policy.",
        )
    }

    pub fn invalid_request(msg: impl Into<String>) -> Self {
        Self::new(
            JudgeErrorKind::InvalidRequest,
            CODE_AI_SETTING_INVALID,
            msg,
            "Fix the judge request bounds or organisation judge setting.",
        )
    }

    pub fn pending(msg: impl Into<String>) -> Self {
        Self::new(
            JudgeErrorKind::Pending,
            CODE_AI_BACKEND_UNAVAILABLE,
            msg,
            "Treat in-flight judge evaluations as could_not_look (Ask) until resolved.",
        )
    }

    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self::new(
            JudgeErrorKind::Unsupported,
            CODE_AI_BACKEND_UNAVAILABLE,
            msg,
            "Use single-request completion or choose a backend with batch support.",
        )
    }

    #[must_use]
    pub const fn could_not_look_cause(&self) -> CouldNotLookCause {
        match self.kind {
            JudgeErrorKind::Timeout => CouldNotLookCause::Timeout,
            JudgeErrorKind::BudgetExceeded => CouldNotLookCause::Budget,
            JudgeErrorKind::BackendUnavailable | JudgeErrorKind::Unsupported => {
                CouldNotLookCause::BackendDown
            }
            JudgeErrorKind::Pending => CouldNotLookCause::Pending,
            JudgeErrorKind::MalformedResponse
            | JudgeErrorKind::PermissiveRejected
            | JudgeErrorKind::InvalidRequest => CouldNotLookCause::Malformed,
            JudgeErrorKind::PolicyDenied => CouldNotLookCause::PolicyDenied,
        }
    }
}

impl fmt::Display for JudgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for JudgeError {}

impl From<JudgeError> for CodedError {
    fn from(value: JudgeError) -> Self {
        value.error
    }
}

impl TokenUsageLedger {
    #[must_use]
    pub const fn total_tokens(&self) -> u64 {
        let base = self.prompt_tokens.saturating_add(self.completion_tokens);
        if self.prompt_includes_cached {
            base
        } else {
            base.saturating_add(self.cached_tokens)
        }
    }
}

impl JudgeResponse {
    pub fn raw_json_str(&self) -> Result<&str, JudgeError> {
        std::str::from_utf8(&self.raw_json_bytes)
            .map_err(|_| JudgeError::malformed("judge raw_json_bytes is not valid UTF-8"))
    }
}
