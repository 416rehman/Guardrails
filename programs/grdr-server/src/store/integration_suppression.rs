// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! An organisation's list of email addresses its alerts no longer reach: who reads it, and the
//! clear that lets an address be tried again.

use grdr_integrations::suppression::normalise_address;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_model::{AuditEntry, CodedError};
use grdr_ports::OrgId;
use jiff::Timestamp;
use uuid::Uuid;

use super::AppState;
use super::outbox::OutboxWorker;
use super::outbox::suppression::SuppressedAddress;
use crate::auth::AuthContext;

const AUDIT_KIND_CLEARED: &str = "integration.suppression.cleared";
const MAX_EMAIL_ADDRESS_BYTES: usize = 254;

impl AppState {
    pub(crate) fn list_suppressed_addresses(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<SuppressedAddress>, CodedError> {
        let org = OrgId::new(&auth.tenant_id)?;
        OutboxWorker::for_app_state(self)?.list_suppressed_addresses(&org)
    }

    /// Takes `address` off the organisation's list and audits it; the address goes back on the
    /// list if the audit cannot be written.
    pub(crate) async fn clear_suppressed_address_as(
        &self,
        auth: &AuthContext,
        address: &str,
    ) -> Result<(), CodedError> {
        if address.len() > MAX_EMAIL_ADDRESS_BYTES {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!("Email address exceeds {MAX_EMAIL_ADDRESS_BYTES} bytes."),
                "Provide a valid email address.",
            ));
        }
        let org = OrgId::new(&auth.tenant_id)?;
        let address = normalise_address(address);
        let worker = OutboxWorker::for_app_state(self)?;
        let deleted = worker
            .clear_suppressed_address(&org, &address)?
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    "That address is not on the suppression list.",
                    "Refresh the suppression list.",
                )
            })?;
        let entry = AuditEntry {
            id: format!("aud-{}", Uuid::now_v7().simple()),
            kind: AUDIT_KIND_CLEARED.into(),
            actor: auth.principal_id.clone(),
            summary: auth.with_confirm_note(format!(
                "Cleared {} from the suppression list",
                deleted.reason.as_str()
            )),
            target: address,
            organisation: Some(org.as_str().to_owned()),
            timestamp: Timestamp::now(),
            policy_change: None,
        };
        let audit_res = {
            let mut guard = self.inner.write().await;
            self.append_endpoint_audit(&mut guard, &[entry])
        };
        if let Err(err) = audit_res {
            return Err(match worker.restore_suppressed_address(&org, &deleted) {
                Ok(()) => err,
                Err(undo) => unaudited_clear(&err, &undo),
            });
        }
        auth.mark_confirm_audit_recorded();
        Ok(())
    }
}

/// The audit record failed and so did putting the address back: the address stays cleared
/// without a record, which the caller must hear rather than a plain storage error.
fn unaudited_clear(audit: &CodedError, undo: &CodedError) -> CodedError {
    tracing::error!(
        audit = %audit.code,
        undo = %undo.code,
        "a suppression list change could not be audited or undone"
    );
    CodedError::new(
        audit.code.clone(),
        format!(
            "{} The address could not be put back on the list ({}), so it stays cleared without an audit record.",
            audit.message, undo.code
        ),
        "Check the server storage, then review the organisation's suppression list.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unaudited_clear_exposes_only_the_undo_code() {
        let audit = CodedError::new("GRDR-AUDIT-0001", "Audit write failed.", "Retry.");
        let undo = CodedError::new("GRDR-STORE-9999", "sqlite path /secret/outbox.db", "Fix.");
        let combined = unaudited_clear(&audit, &undo);
        assert_eq!(combined.code, "GRDR-AUDIT-0001");
        assert!(combined.message.contains("GRDR-STORE-9999"));
        assert!(!combined.message.contains("/secret/outbox.db"));
    }
}
