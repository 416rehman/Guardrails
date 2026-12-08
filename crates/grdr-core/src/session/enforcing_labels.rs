// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Data-driven enforcing session label expansion and application onto session taint state (`D-28`).

use std::collections::BTreeSet;

use grdr_model::SessionLabel;

use crate::session::baseline::MassChangeBreakerState;
use crate::session::taint::{ConfidentialityAxis, IntegrityTaintAxis, TwoAxisTaintState};

const CORE_LABEL_EXPANSIONS: &[(SessionLabel, &[&str])] = &[
    (
        SessionLabel::CredentialAccessed,
        &[
            "credential_accessed",
            "credential-accessed",
            "secret-read",
            "sensitive",
        ],
    ),
    (
        SessionLabel::UntrustedWebFetched,
        &[
            "untrusted_web_fetched",
            "untrusted-web-fetched",
            "untrusted-input",
            "untrusted",
        ],
    ),
    (
        SessionLabel::RepeatedDenials,
        &["repeated_denials", "repeated-denials"],
    ),
    (
        SessionLabel::TaintedExfilRisk,
        &["tainted_exfil_risk", "tainted-exfil-risk"],
    ),
];

const INTEGRITY_LABEL_EXPANSIONS: &[(IntegrityTaintAxis, &[&str])] = &[
    (
        IntegrityTaintAxis::UntrustedWeb,
        &["untrusted-web", "untrusted-input", "untrusted"],
    ),
    (
        IntegrityTaintAxis::UntrustedMcp,
        &["untrusted-mcp", "untrusted-input", "untrusted"],
    ),
    (
        IntegrityTaintAxis::UntrustedRepo,
        &["untrusted-repo", "untrusted-input", "untrusted"],
    ),
    (
        IntegrityTaintAxis::UntrustedPaste,
        &["untrusted-paste", "untrusted-input", "untrusted"],
    ),
];

const CONFIDENTIALITY_LABEL_EXPANSIONS: &[(ConfidentialityAxis, &[&str])] = &[
    (
        ConfidentialityAxis::SecretRead,
        &["secret-read", "sensitive"],
    ),
    (
        ConfidentialityAxis::SensitiveConfidential,
        &["sensitive-confidential", "sensitive"],
    ),
    (
        ConfidentialityAxis::SensitiveSecret,
        &["sensitive-secret", "sensitive"],
    ),
    (
        ConfidentialityAxis::SensitiveRegulated,
        &["sensitive-regulated", "sensitive"],
    ),
    (
        ConfidentialityAxis::HoneytokenTouched,
        &["honeytoken-touched", "sensitive"],
    ),
];

/// Returns true for non-empty deterministic enforcing labels allowed in Cedar conditions.
#[must_use]
pub fn is_enforcing_label(label: &str) -> bool {
    let trimmed = label.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with("advisory.")
        && !trimmed.starts_with("model.")
        && trimmed != "injection-suspected"
}

/// Unifies core labels, `extra_labels`, two-axis taint, and breaker state into Cedar-visible enforcing labels.
#[must_use]
pub fn collect_enforcing_labels_from_parts(
    labels: &BTreeSet<SessionLabel>,
    extra_labels: &BTreeSet<String>,
    taint: &TwoAxisTaintState,
    breaker_state: MassChangeBreakerState,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for core in labels {
        for (variant, expanded) in CORE_LABEL_EXPANSIONS {
            if core == variant {
                for &lbl in *expanded {
                    out.insert(lbl.to_owned());
                }
            }
        }
    }
    for raw in extra_labels {
        let trimmed = raw.trim();
        if is_enforcing_label(trimmed) {
            out.insert(trimmed.to_owned());
        }
    }
    for axis in &taint.integrity {
        for (variant, expanded) in INTEGRITY_LABEL_EXPANSIONS {
            if axis == variant {
                for &lbl in *expanded {
                    out.insert(lbl.to_owned());
                }
            }
        }
    }
    for axis in &taint.confidentiality {
        for (variant, expanded) in CONFIDENTIALITY_LABEL_EXPANSIONS {
            if axis == variant {
                for &lbl in *expanded {
                    out.insert(lbl.to_owned());
                }
            }
        }
    }
    if breaker_state == MassChangeBreakerState::TrippedPausedForRestore {
        out.insert("mass-change".to_owned());
    }
    add_label_rollups(&mut out);
    out
}

/// Extracts propagatable confidentiality and integrity labels carried into written files.
#[must_use]
pub fn propagatable_file_labels(enforcing: &BTreeSet<String>) -> BTreeSet<String> {
    enforcing
        .iter()
        .filter(|lbl| is_propagatable_taint_label(lbl))
        .cloned()
        .collect()
}

/// Applies propagated file labels into session `labels`, `extra_labels`, and `TwoAxisTaintState`.
pub fn apply_labels_to_session(
    file_labels: &BTreeSet<String>,
    labels: &mut BTreeSet<SessionLabel>,
    extra_labels: &mut BTreeSet<String>,
    taint: &mut TwoAxisTaintState,
) {
    for raw in file_labels {
        let lbl = raw.trim();
        if !is_enforcing_label(lbl) {
            continue;
        }
        match lbl {
            "credential_accessed" | "credential-accessed" | "secret-read" => {
                labels.insert(SessionLabel::CredentialAccessed);
                extra_labels.insert("secret-read".to_owned());
                record_conf_if_absent(taint, ConfidentialityAxis::SecretRead);
            }
            "sensitive-confidential" | "sensitive:confidential" => {
                extra_labels.insert("sensitive-confidential".to_owned());
                record_conf_if_absent(taint, ConfidentialityAxis::SensitiveConfidential);
            }
            "sensitive-secret" | "sensitive:secret" => {
                extra_labels.insert("sensitive-secret".to_owned());
                record_conf_if_absent(taint, ConfidentialityAxis::SensitiveSecret);
            }
            "sensitive-regulated" | "sensitive:regulated" => {
                extra_labels.insert("sensitive-regulated".to_owned());
                record_conf_if_absent(taint, ConfidentialityAxis::SensitiveRegulated);
            }
            "honeytoken-touched" => {
                extra_labels.insert("honeytoken-touched".to_owned());
                record_conf_if_absent(taint, ConfidentialityAxis::HoneytokenTouched);
            }
            "untrusted_web_fetched" | "untrusted-web-fetched" | "untrusted-web" => {
                labels.insert(SessionLabel::UntrustedWebFetched);
                extra_labels.insert("untrusted-input".to_owned());
                record_int_if_absent(taint, IntegrityTaintAxis::UntrustedWeb);
            }
            "untrusted-mcp" => {
                extra_labels.insert("untrusted-mcp".to_owned());
                extra_labels.insert("untrusted-input".to_owned());
                record_int_if_absent(taint, IntegrityTaintAxis::UntrustedMcp);
            }
            "untrusted-repo" => {
                extra_labels.insert("untrusted-repo".to_owned());
                extra_labels.insert("untrusted-input".to_owned());
                record_int_if_absent(taint, IntegrityTaintAxis::UntrustedRepo);
            }
            "untrusted-paste" => {
                extra_labels.insert("untrusted-paste".to_owned());
                extra_labels.insert("untrusted-input".to_owned());
                record_int_if_absent(taint, IntegrityTaintAxis::UntrustedPaste);
            }
            "untrusted-input" | "untrusted" => {
                extra_labels.insert("untrusted-input".to_owned());
                extra_labels.insert(lbl.to_owned());
            }
            "sensitive" => {
                extra_labels.insert("sensitive".to_owned());
            }
            other => {
                if is_propagatable_taint_label(other) {
                    extra_labels.insert(other.to_owned());
                }
            }
        }
    }
}

fn is_propagatable_taint_label(lbl: &str) -> bool {
    is_enforcing_label(lbl)
        && (matches!(
            lbl,
            "credential_accessed"
                | "credential-accessed"
                | "secret-read"
                | "sensitive"
                | "honeytoken-touched"
                | "untrusted_web_fetched"
                | "untrusted-web-fetched"
                | "untrusted-input"
                | "untrusted"
        ) || lbl.starts_with("sensitive-")
            || lbl.starts_with("sensitive:")
            || lbl.starts_with("untrusted-")
            || lbl.starts_with("untrusted:"))
}

fn add_label_rollups(out: &mut BTreeSet<String>) {
    let has_sensitive = out.iter().any(|l| {
        l == "credential_accessed"
            || l == "credential-accessed"
            || l == "secret-read"
            || l == "honeytoken-touched"
            || l.starts_with("sensitive-")
            || l.starts_with("sensitive:")
    });
    if has_sensitive {
        out.insert("sensitive".to_owned());
    }
    let has_secret = out
        .iter()
        .any(|l| l == "credential_accessed" || l == "credential-accessed" || l == "secret-read");
    if has_secret {
        out.insert("secret-read".to_owned());
    }
    let has_untrusted = out.iter().any(|l| {
        l == "untrusted_web_fetched"
            || l == "untrusted-web-fetched"
            || l.starts_with("untrusted-")
            || l.starts_with("untrusted:")
    });
    if has_untrusted {
        out.insert("untrusted".to_owned());
        out.insert("untrusted-input".to_owned());
    }
}

fn record_conf_if_absent(taint: &mut TwoAxisTaintState, axis: ConfidentialityAxis) {
    if !taint.confidentiality.contains(&axis) {
        taint.record_confidentiality(axis);
    }
}

fn record_int_if_absent(taint: &mut TwoAxisTaintState, axis: IntegrityTaintAxis) {
    if !taint.integrity.contains(&axis) {
        taint.record_integrity_taint(axis);
    }
}
