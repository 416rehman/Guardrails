// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::MessageKey;
use serde::{Deserialize, Serialize};

use crate::message::MessageRef;

pub const CODE_LENS_FILTER: &str = "GRDR-LENS-0001";
pub const CODE_LENS_VALUE: &str = "GRDR-LENS-0002";
pub const CODE_LENS_UNAVAILABLE: &str = "GRDR-LENS-0003";

/// Why a filter was refused, with what the person needs to fix it. The words come from
/// language tokens, so each reader sees their own locale (D-69).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FilterIssue {
    UnknownField {
        field: String,
        suggestion: Option<String>,
    },
    ContentField {
        field: String,
    },
    Syntax,
    BareLiteral {
        literal: String,
    },
    TooLong {
        max: u32,
    },
    TooDeep {
        max: u32,
    },
    TooManyTerms {
        max: u32,
    },
    ExpectsNumber {
        field: String,
    },
    ExpectsBool {
        field: String,
    },
    ExpectsTime {
        field: String,
    },
    ExpectsChoice {
        field: String,
    },
    InvalidChoice {
        field: String,
        value: String,
        accepted: String,
    },
}

/// Why a Lens could not be built, decoded or patched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LensError {
    Filter {
        issue: FilterIssue,
    },
    /// A link or request carried a value the key does not accept.
    Value {
        key: String,
        value: String,
    },
    /// The embedded field registry or limits could not be read.
    Unavailable {
        detail: String,
    },
}

impl FilterIssue {
    #[must_use]
    pub fn message(&self) -> MessageRef {
        match self {
            Self::UnknownField {
                field,
                suggestion: None,
            } => MessageRef::new(MessageKey::UiLensIssueUnknownField, &[("field", field)]),
            Self::UnknownField {
                field,
                suggestion: Some(suggestion),
            } => MessageRef::new(
                MessageKey::UiLensIssueUnknownFieldSuggest,
                &[("field", field), ("suggestion", suggestion)],
            ),
            Self::ContentField { field } => {
                MessageRef::new(MessageKey::UiLensIssueContentField, &[("field", field)])
            }
            Self::Syntax => MessageRef::new(MessageKey::UiLensIssueSyntax, &[]),
            Self::BareLiteral { literal } => {
                MessageRef::new(MessageKey::UiLensIssueBareLiteral, &[("literal", literal)])
            }
            Self::TooLong { max } => {
                MessageRef::new(MessageKey::UiLensIssueTooLong, &[("max", &max.to_string())])
            }
            Self::TooDeep { max } => {
                MessageRef::new(MessageKey::UiLensIssueTooDeep, &[("max", &max.to_string())])
            }
            Self::TooManyTerms { max } => MessageRef::new(
                MessageKey::UiLensIssueTooManyTerms,
                &[("max", &max.to_string())],
            ),
            Self::ExpectsNumber { field } => {
                MessageRef::new(MessageKey::UiLensIssueExpectsNumber, &[("field", field)])
            }
            Self::ExpectsBool { field } => {
                MessageRef::new(MessageKey::UiLensIssueExpectsBool, &[("field", field)])
            }
            Self::ExpectsTime { field } => {
                MessageRef::new(MessageKey::UiLensIssueExpectsTime, &[("field", field)])
            }
            Self::ExpectsChoice { field } => {
                MessageRef::new(MessageKey::UiLensIssueExpectsChoice, &[("field", field)])
            }
            Self::InvalidChoice {
                field,
                value,
                accepted,
            } => MessageRef::new(
                MessageKey::UiLensIssueInvalidChoice,
                &[("field", field), ("value", value), ("accepted", accepted)],
            ),
        }
    }
}

impl LensError {
    pub(crate) fn value(key: &str, value: &str) -> Self {
        Self::Value {
            key: key.to_owned(),
            value: value.to_owned(),
        }
    }

    /// The registered `GRDR-LENS-*` code of this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Filter { .. } => CODE_LENS_FILTER,
            Self::Value { .. } => CODE_LENS_VALUE,
            Self::Unavailable { .. } => CODE_LENS_UNAVAILABLE,
        }
    }

    #[must_use]
    pub fn message(&self) -> MessageRef {
        match self {
            Self::Filter { issue } => issue.message(),
            Self::Value { key, value } => MessageRef::new(
                MessageKey::UiLensIssueBadLinkValue,
                &[("key", key), ("value", value)],
            ),
            Self::Unavailable { .. } => MessageRef::new(MessageKey::UiLensIssueUnavailable, &[]),
        }
    }
}

impl std::fmt::Display for LensError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Filter { issue } => write!(f, "{}: {issue:?}", self.code()),
            Self::Value { key, value } => write!(f, "{}: invalid `{key}`: `{value}`", self.code()),
            Self::Unavailable { detail } => write!(f, "{}: {detail}", self.code()),
        }
    }
}

impl std::error::Error for LensError {}
