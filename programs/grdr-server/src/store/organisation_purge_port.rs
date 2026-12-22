// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `TenantPort` implementation forwarding operator lifecycle and support operations.

use super::super::operator_state::{PortFuture, ShredOutcome, TenantPort};
use super::TenantMaintenance;
use grdr_ports::OrgId;

impl TenantPort for TenantMaintenance {
    fn hold_count<'a>(&'a self, org: &'a OrgId) -> PortFuture<'a, usize> {
        Box::pin(self.held(org))
    }

    fn shred<'a>(&'a self, org: &'a OrgId) -> PortFuture<'a, ShredOutcome> {
        Box::pin(self.shred_here(org))
    }

    fn forget<'a>(&'a self, org: &'a OrgId) -> PortFuture<'a, ()> {
        Box::pin(self.forget_here(org))
    }

    fn support_overview<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> PortFuture<'a, grdr_model::OverviewResponse> {
        Box::pin(self.support_overview_for(org))
    }

    fn support_audit_snapshot<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> PortFuture<'a, Vec<grdr_model::AuditEntry>> {
        Box::pin(self.support_audit_snapshot_for(org))
    }

    fn append_support_audit<'a>(
        &'a self,
        org: &'a OrgId,
        entry: grdr_model::AuditEntry,
    ) -> PortFuture<'a, ()> {
        Box::pin(self.append_support_audit_for(org, entry))
    }

    fn raise_break_glass_notice<'a>(
        &'a self,
        grant: &'a super::super::support_access::SupportGrantRecord,
        verb: &'a str,
    ) -> PortFuture<'a, ()> {
        Box::pin(self.raise_break_glass_notice_for(grant, verb))
    }

    fn withdraw_break_glass_notice<'a>(
        &'a self,
        grant: &'a super::super::support_access::SupportGrantRecord,
        verb: &'a str,
    ) -> PortFuture<'a, ()> {
        Box::pin(self.withdraw_break_glass_notice_for(grant, verb))
    }

    fn emit_support_live(&self, org: &OrgId, scope: &'static str, topic: &str, summary: String) {
        self.emit_support_live_for(org, scope, topic, summary);
    }

    fn prune_support_audit<'a>(
        &'a self,
        cutoff: jiff::Timestamp,
        orgs: &'a [OrgId],
    ) -> PortFuture<'a, ()> {
        Box::pin(self.prune_support_audits_for(cutoff, orgs))
    }

    fn preflight_metadata<'a>(
        &'a self,
    ) -> PortFuture<'a, (Vec<String>, Result<u32, grdr_model::CodedError>)> {
        Box::pin(self.preflight_metadata_for())
    }

    fn event_lake_probe<'a>(&'a self) -> PortFuture<'a, Result<String, String>> {
        Box::pin(self.event_lake_probe_for())
    }
}
