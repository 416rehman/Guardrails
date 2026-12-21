// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "surfaces_exports_grc.rs"]
mod grc;
#[path = "../outbox.rs"]
pub(crate) mod outbox;

use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{CodedError, Finding};
use grdr_ports::{OrgId, SingleCtx};

use self::outbox::OutboxWorker;
use self::outbox::egress::DESTINATIONS_FILE_ACTOR;

use super::surfaces_respond_hunts::record_belongs_to_org;
use super::{AppState, StorageBackend, StoreData};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutboxMode {
    Disabled,
    Ephemeral,
    Embedded,
    Shared,
}

impl OutboxMode {
    pub(crate) const fn supports_live_feed(self) -> bool {
        matches!(self, Self::Embedded | Self::Ephemeral)
    }

    pub(crate) fn status(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Ephemeral => "ephemeral",
            Self::Embedded => "embedded",
            Self::Shared => "shared",
        }
    }
}

/// Only `server_org` on a server with a local outbox owns unassigned records.
pub(crate) fn owns_unassigned(org: &str, server_org: &str, local: bool) -> bool {
    local && org == server_org
}

pub(crate) fn org_owns_device(
    data: &StoreData,
    org: &str,
    server_org: &str,
    device_id: &str,
    local: bool,
) -> bool {
    data.respond.device_orgs.get(device_id).map_or_else(
        || owns_unassigned(org, server_org, local),
        |owner| owner == org,
    )
}

pub(crate) fn org_owns_record(
    data: &StoreData,
    org: &str,
    server_org: &str,
    session_id: &str,
    device_id: &str,
    local: bool,
) -> bool {
    if data
        .respond
        .device_orgs
        .get(device_id)
        .is_some_and(|owner| owner != org)
    {
        return false;
    }
    record_belongs_to_org(
        org,
        session_id,
        device_id,
        &data.respond.session_orgs,
        &data.respond.device_orgs,
    ) || (owns_unassigned(org, server_org, local)
        && !data.respond.session_orgs.contains_key(session_id)
        && !data.respond.device_orgs.contains_key(device_id))
}

pub(crate) fn org_owns_finding(
    data: &StoreData,
    org: &str,
    server_org: &str,
    finding: &Finding,
    local: bool,
) -> bool {
    match data.respond.finding_orgs.get(&finding.id) {
        Some(owner) => owner == org,
        None => org_owns_record(
            data,
            org,
            server_org,
            &finding.session_id,
            &finding.device_id,
            local,
        ),
    }
}

pub(super) fn tenant_evidence(
    data: &StoreData,
    ctx: &SingleCtx,
    server_org: &OrgId,
    local: bool,
) -> StoreData {
    let org = ctx.organisation_id().as_str();
    let server_org = server_org.as_str();
    let owns_unassigned = owns_unassigned(org, server_org, local);
    let owns = |session: &str, device: &str| {
        org_owns_record(data, org, server_org, session, device, local)
    };
    let mut scoped = StoreData {
        packs: data.packs_for(org).to_vec(),
        privacy: data.org_privacy(org).clone(),
        kill_switch: data.kill_switch_for(org).clone(),
        integrations: data.integrations_for(org).to_vec(),
        held_ceiling: data.held_ceiling,
        ..StoreData::default()
    };
    scoped.devices.extend(
        data.devices
            .iter()
            .filter(|d| org_owns_device(data, org, server_org, &d.id, local))
            .cloned(),
    );
    scoped.attempts.extend(
        data.attempts
            .iter()
            .filter(|r| owns(&r.session_id, &r.device_id))
            .cloned(),
    );
    scoped.receipts.extend(
        data.receipts
            .iter()
            .filter(|r| owns(&r.session_id, &r.device_id))
            .cloned(),
    );
    scoped.approvals.extend(
        data.approvals
            .iter()
            .filter(|r| owns(&r.session_id, &r.device_id))
            .cloned(),
    );
    scoped.grants.extend(
        data.grants
            .iter()
            .filter(|r| owns(&r.session_id, &r.device_id))
            .cloned(),
    );
    scoped.findings.extend(
        data.findings
            .iter()
            .filter(|r| org_owns_finding(data, org, server_org, r, local))
            .cloned(),
    );
    let owned_users: std::collections::BTreeSet<&str> = scoped
        .devices
        .iter()
        .filter_map(|d| d.user_id.as_deref())
        .chain(scoped.attempts.iter().filter_map(|a| a.user_id.as_deref()))
        .collect();
    let foreign_users: std::collections::BTreeSet<&str> = data
        .devices
        .iter()
        .filter(|d| !org_owns_device(data, org, server_org, &d.id, local))
        .filter_map(|d| d.user_id.as_deref())
        .chain(
            data.attempts
                .iter()
                .filter(|r| !owns(&r.session_id, &r.device_id))
                .filter_map(|a| a.user_id.as_deref()),
        )
        .collect();
    scoped.user_directory.extend(
        data.user_directory
            .iter()
            .filter(|u| {
                let id = u.id.as_str();
                owned_users.contains(id) || (owns_unassigned && !foreign_users.contains(id))
            })
            .cloned(),
    );
    scoped
}

pub(super) fn tenant_evidence_for_org(
    data: &StoreData,
    org_id: &str,
    server_org: &str,
    local: bool,
) -> StoreData {
    let Ok(server_org_id) = OrgId::new(server_org) else {
        return StoreData::default();
    };
    grdr_ports::OrgId::new(org_id)
        .map(|id| tenant_evidence(data, &SingleCtx::new(id), &server_org_id, local))
        .unwrap_or_default()
}

impl AppState {
    pub(crate) fn outbox_mode(&self) -> OutboxMode {
        match self.backend {
            StorageBackend::Memory if self.ephemeral_outbox => OutboxMode::Ephemeral,
            StorageBackend::Memory => OutboxMode::Disabled,
            StorageBackend::Disk(_) => OutboxMode::Embedded,
            StorageBackend::Ha { .. } | StorageBackend::Distributed { .. } => OutboxMode::Shared,
        }
    }

    pub(crate) async fn apply_shared_outbox_config(&self) -> Result<(), CodedError> {
        if self.outbox_mode() != OutboxMode::Shared {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Applying shared delivery settings requires HA or Distributed storage.",
                "Select the shared server storage profile.",
            ));
        }
        OutboxWorker::apply_shared_declaration(self).await
    }

    pub async fn provision_outbox_secret(
        &self,
        org_and_key: &str,
        value: &str,
    ) -> Result<(), CodedError> {
        let Some((org, key)) = org_and_key.split_once(':') else {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Outbox secret target must be ORG:KEY.",
                "Pass the organisation and the SecretRef key separated by a colon.",
            ));
        };
        let org_id = self::outbox::bootstrap::resolve_org_id(org)?;
        OutboxWorker::for_app_state(self)?
            .provision_secret(&org_id, key, value)
            .await
    }

    /// Starts the delivery worker for a newly opened organisation, first bringing the
    /// destinations file's egress settings into force, each change audited before it is saved.
    pub async fn start_organisation_outbox_delivery(&self) -> Result<(), CodedError> {
        let shared = self.outbox_mode() == OutboxMode::Shared;
        if !shared
            && !self
                .organisation_directory
                .current(self.org_id())?
                .is_some_and(|org| org.has_tenant_data())
        {
            return Ok(());
        }
        if self.outbox_mode() == OutboxMode::Disabled {
            self.start_outbox_delivery(None);
            return Ok(());
        }
        let worker = OutboxWorker::for_app_state(self)?;
        if !shared {
            self.apply_egress_settings(&worker, worker.declared_egress(), DESTINATIONS_FILE_ACTOR)
                .await?;
        }
        self.start_outbox_delivery(Some(&worker));
        Ok(())
    }
    /// Records the store as it is now, so only records written after startup reach destinations.
    pub async fn start_event_feed(&self) -> Result<(), CodedError> {
        let data = self.inner.read().await;
        self.feed.baseline(&data)
    }
}
