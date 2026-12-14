// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The critical Finding that tells an organisation's owners and sinks about break-glass at once
//! (design/21 section 8). It is stored as part of the grant change: a change whose Finding
//! cannot be stored does not happen.

use grdr_model::{CodedError, Finding, FindingClass, FindingLifecycle, FindingSeverity};
use jiff::Timestamp;

use super::AppState;
use super::support_access::SupportGrantRecord;

pub(super) fn notice_id(grant: &SupportGrantRecord, verb: &str) -> String {
    format!("support_{}_{verb}", grant.id)
}

pub(super) fn break_glass_finding(
    grant: &SupportGrantRecord,
    verb: &str,
    now: Timestamp,
) -> Finding {
    Finding {
        organisation: Some(grant.org_id.clone()),
        id: notice_id(grant, verb),
        session_id: "support-access".to_owned(),
        device_id: "server".to_owned(),
        device_name: "server".to_owned(),
        agent_name: "operator support access".to_owned(),
        class: FindingClass::Other,
        finding_class_other: Some("operator_break_glass".to_owned()),
        severity: FindingSeverity::Critical,
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title: format!("Operator break-glass access {verb}"),
        summary: format!(
            "{} {verb} break-glass access to this organisation's metadata (grant {}). Review it under Settings, Support access, and revoke it if you did not expect it.",
            grant.approver().unwrap_or(&grant.requested_by),
            grant.id,
        ),
        target: grant.id.clone(),
        detected_at: now,
    }
}

impl AppState {
    /// Stores the break-glass Finding, which the live feed routes to the organisation's sinks.
    pub(super) async fn raise_break_glass_notice(
        &self,
        grant: &SupportGrantRecord,
        verb: &str,
    ) -> Result<(), CodedError> {
        let finding = break_glass_finding(grant, verb, Timestamp::now());
        let mut data = self.inner.write().await;
        if data.findings.iter().any(|f| f.id == finding.id) {
            return Ok(());
        }
        data.findings.insert(0, finding);
        if let Err(err) = self.persist_store(&mut data) {
            let id = notice_id(grant, verb);
            data.findings.retain(|f| f.id != id);
            return Err(err);
        }
        Ok(())
    }

    /// Takes back a Finding whose grant change did not happen after all.
    pub(super) async fn withdraw_break_glass_notice(&self, grant: &SupportGrantRecord, verb: &str) {
        let id = notice_id(grant, verb);
        let mut data = self.inner.write().await;
        data.findings.retain(|f| f.id != id);
        if let Err(err) = self.persist_store(&mut data) {
            tracing::error!(grant = %grant.id, code = %err.code, "break-glass notice for an undone change could not be removed");
        }
    }
}
