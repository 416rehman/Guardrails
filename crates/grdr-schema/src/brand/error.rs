// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum BrandError {
    #[error("GRDR-BRAND-0001: the brand manifest does not match its schema: {detail}")]
    Malformed { detail: String },
    #[error(
        "GRDR-BRAND-0002: the brand manifest declares schema `{found}`; this build reads `{expected}`"
    )]
    Schema {
        found: String,
        expected: &'static str,
    },
    #[error("GRDR-BRAND-0003: brand manifest key `{key}` is empty")]
    Empty { key: String },
    #[error(
        "GRDR-BRAND-0004: `identity.namespace` `{found}` is not a wire namespace (a lowercase letter, then lowercase letters, digits or `_`)"
    )]
    Namespace { found: String },
    #[error(
        "GRDR-BRAND-0005: `identity.namespace` is `{found}` but the wire namespace is `{expected}`; the namespace is Class A and a rebrand keeps it (design/36 LBC-3)"
    )]
    NamespaceChanged { found: String, expected: String },
    #[error("GRDR-BRAND-0006: `identity.domain` `{found}` is not a lowercase DNS name")]
    Domain { found: String },
    #[error(
        "GRDR-BRAND-0007: `{key}` is `{value}` with `on_domain = true`, but it is not under the brand domain `{domain}`"
    )]
    OffDomain {
        key: String,
        value: String,
        domain: String,
    },
    #[error("GRDR-BRAND-0008: packaging template token `{token}` is not a brand value: {reason}")]
    Template { token: String, reason: String },
    #[error("GRDR-BRAND-0009: `{key}` `{found}` is not a safe single path segment")]
    UnsafePathSegment { key: String, found: String },
    #[error("GRDR-BRAND-0010: `{key}` `{value}` is invalid: {reason}")]
    InvalidField {
        key: String,
        value: String,
        reason: String,
    },
}
