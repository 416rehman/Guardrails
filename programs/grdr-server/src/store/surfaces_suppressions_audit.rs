// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Redacted audit formatting and emission helpers for rule suppressions.

use jiff::Timestamp;
use uuid::Uuid;

use grdr_crypto::domain_sha256_hex;
use grdr_model::{AuditEntry, Suppression};

use crate::auth::AuthContext;
use crate::store::StoreData;

const AUDIT_DIGEST_DOMAIN: &str = "grdr.audit.suppression.v1";

pub(super) fn short_hex(hex: &str) -> &str {
    hex.get(..12).unwrap_or(hex)
}

pub(super) fn short_digest(text: &str) -> String {
    let full = domain_sha256_hex(AUDIT_DIGEST_DOMAIN, text.as_bytes());
    full.get(..12).unwrap_or(&full).to_owned()
}

pub(super) fn format_expiry(sup: &Suppression) -> String {
    sup.expires_at
        .as_ref()
        .and_then(|t| Timestamp::new(t.seconds, t.nanos).ok())
        .map_or_else(|| "an unknown date".into(), |t| t.to_string())
}

pub(super) fn push_audit(
    data: &mut StoreData,
    auth: &AuthContext,
    kind: &str,
    summary: String,
    sup: &Suppression,
    now: Timestamp,
) {
    data.audit.insert(
        0,
        AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: now,
            kind: kind.into(),
            actor: auth.principal_id.clone(),
            summary: auth.with_confirm_note(summary),
            target: sup.suppression_id.clone(),
            organisation: Some(auth.tenant_id.clone()),
            policy_change: None,
        },
    );
}
