// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Records a machine an enrolment rule admitted in every place a joined machine lives: the
//! device credential, the device table, the device org map, the federation record, the rule's
//! join history and the audit log. Nothing stays behind when one step fails.

use axum::Json;
use grdr_identity::attest::BootKeyCertificate;
use grdr_model::{AuditEntry, Device, InstallProfile, TrustedKeyInfo};
use grdr_proto::common::CollectionKind;
use grdr_wire::device_request::device_id_for_key;
use jiff::Timestamp;

use crate::store::AuditActor;

use super::enrol::{EnrolmentDecisionResponse, StoreUndo, revert_admitted_store};
use super::enrol_rules::{EnrolmentRule, RuleJoin};
use super::runtime::{api_bad_request, api_conflict, api_denied, api_internal};
use super::types::{
    EnrolledDeviceRecord, EnrolmentOrigin, FedError, FederationRuntime, FederationState,
    KeyProtectionGrade, ServerEnrolmentState, public_fleet_key_error,
};

const UNKNOWN_PLATFORM: &str = "unknown";
const MAX_AUDIT_FIELD_CHARS: usize = 128;

/// One machine a rule is about to admit, after its proof has been verified.
pub(super) struct RuleJoinRequest<'a> {
    pub(super) tenant_id: &'a str,
    pub(super) rule: &'a EnrolmentRule,
    pub(super) origin: EnrolmentOrigin,
    pub(super) device_id: &'a str,
    pub(super) hostname: &'a str,
    pub(super) boot_id: &'a str,
    pub(super) public_key_b64: &'a str,
    pub(super) key_protection: KeyProtectionGrade,
    pub(super) hardware_key_b64: Option<&'a str>,
    pub(super) hardware_serial_hmac: Option<&'a str>,
    pub(super) hardware_udid_hmac: Option<&'a str>,
    pub(super) identity_summary: &'a str,
    pub(super) subject: Option<&'a str>,
    pub(super) audit_kind: &'static str,
}

/// Plain text safe to write into an audit summary: control characters dropped, length bounded.
pub(super) fn audit_text(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(MAX_AUDIT_FIELD_CHARS)
        .collect()
}

pub(super) fn audit_entry(
    kind: &str,
    actor: &AuditActor,
    target: &str,
    summary: String,
    tenant_id: &str,
    now: Timestamp,
) -> AuditEntry {
    actor.entry(
        now,
        kind,
        audit_text(target),
        summary,
        Some(tenant_id.to_owned()),
    )
}

/// Audits a join an organisation's rules refused, then hands the refusal back to the caller.
pub(super) async fn refuse_join(
    st: &FederationState,
    tenant_id: &str,
    kind: &str,
    actor: &str,
    target: &str,
    summary: String,
    refusal: FedError,
) -> FedError {
    let refused_actor = AuditActor::device(audit_text(actor));
    let entry = audit_entry(
        kind,
        &refused_actor,
        target,
        summary,
        tenant_id,
        Timestamp::now(),
    );
    let mut store = st.app.inner.write().await;
    if let Err(err) = st.app.append_endpoint_audit(&mut store, &[entry]) {
        tracing::error!(code = %err.code, "a refused enrolment could not be audited");
    }
    refusal
}

/// Validates the identity fields every rule-based join names and ensures `device_id` matches the
/// device public key.
pub(super) fn validate_join_fields(
    st: &FederationState,
    device_id: &str,
    hostname: &str,
    boot_id: &str,
    public_key_b64: &str,
) -> Result<(), FedError> {
    let max = st.app.limits.server.federation.max_rule_text_chars;
    let plain = |text: &str| {
        !text.trim().is_empty()
            && text.chars().count() <= max
            && !text.chars().any(char::is_control)
    };
    if device_id.trim() != device_id
        || !grdr_wire::fleet_response::is_valid_rfc9421_token(device_id)
        || !plain(hostname)
        || !plain(boot_id)
    {
        return Err(api_bad_request(
            "device_id, hostname and boot_id must be plain, non-empty and within the length limit",
        ));
    }
    if public_key_b64.trim() != public_key_b64
        || grdr_crypto::validate_public_key_b64(public_key_b64).is_err()
    {
        return Err(api_bad_request("invalid device key"));
    }
    if device_id != device_id_for_key(public_key_b64) {
        return Err(api_bad_request(
            "device_id must match the device public key",
        ));
    }
    Ok(())
}

/// Admits the machine. `still_valid` runs under the runtime lock and re-checks the trust the
/// caller verified the proof against, which can change while the caller waits on the ledger.
pub(super) async fn commit_rule_join(
    st: &FederationState,
    join: RuleJoinRequest<'_>,
    still_valid: impl FnOnce(&FederationRuntime) -> Result<(), FedError>,
) -> Result<Json<EnrolmentDecisionResponse>, FedError> {
    let now = Timestamp::now();
    let mut store = st.app.inner.write().await;
    let mut rt = st.runtime.write().await;
    still_valid(&rt)?;
    let max_devices = rt.limits.max_devices;
    let keep_joins = rt.limits.federation.max_rule_joins_kept;
    let previous_rule = {
        let tenant = rt
            .tenant(join.tenant_id)
            .ok_or_else(|| api_denied("the organisation has no enrolment rules"))?;
        let current = tenant
            .enrolment_rules
            .get(&join.rule.id)
            .filter(|rule| rule.spec == join.rule.spec)
            .ok_or_else(|| api_denied("the enrolment rule changed while the join was verified"))?;
        let inventoried = match &st.app.storage {
            Some(storage) => storage
                .inventory_device(join.device_id)
                .map_err(|e| api_internal(&e.message))?
                .is_some(),
            None => false,
        };
        if tenant.enrolled_devices.contains_key(join.device_id)
            || store.devices.iter().any(|d| d.id == join.device_id)
            || inventoried
        {
            return Err(api_conflict("Device cannot be enrolled."));
        }
        let inactive = st
            .app
            .inactive_device_ids_for_org(join.tenant_id)
            .map_err(|e| api_internal(&e.message))?;
        let active_count = tenant
            .enrolled_devices
            .iter()
            .filter(|(id, device)| {
                device.state != ServerEnrolmentState::Rejected && !inactive.contains(id.as_str())
            })
            .count();
        if active_count >= max_devices {
            return Err(api_denied("tenant enrolled device cap reached"));
        }
        current.clone()
    };

    let key_id = grdr_crypto::public_key_id_b64(join.public_key_b64)
        .map_err(|e| api_bad_request(&format!("invalid device public key: {e}")))?;
    let device_key = TrustedKeyInfo::device_key(key_id.clone(), join.public_key_b64.to_owned());
    let rollback = st
        .app
        .admit_rule_endpoint(join.tenant_id, &join.rule.id, join.device_id, &device_key)
        .map_err(|err| {
            if crate::fleet_key::is_missing_fleet_key(&err) {
                public_fleet_key_error()
            } else if err.message == "Device cannot be enrolled." {
                api_conflict("Device cannot be enrolled.")
            } else {
                api_denied(&err.message)
            }
        })?;
    let undo = StoreUndo {
        prev_owner: store.device_owners.get(join.device_id).cloned(),
        prev_org: store
            .respond
            .device_orgs
            .insert(join.device_id.to_owned(), join.tenant_id.to_owned()),
    };
    store.devices.push(Device {
        id: join.device_id.to_owned(),
        hostname: join.hostname.to_owned(),
        os: UNKNOWN_PLATFORM.to_owned(),
        arch: UNKNOWN_PLATFORM.to_owned(),
        install_profile: InstallProfile::Protected,
        daemon_version: UNKNOWN_PLATFORM.to_owned(),
        online: true,
        hook_effective: false,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: None,
        user_display: None,
        last_seen: now,
        public_key: Some(device_key),
        last_refusal: None,
    });
    if let Err(err) = st.app.persist_store(&store) {
        let rb = revert_admitted_store(st, &mut store, join.device_id, undo, &rollback);
        return Err(match rb {
            None => api_internal(&err.message),
            Some(rb_err) => api_internal(&format!("{}; rollback failed: {rb_err}", err.message)),
        });
    }

    let record = EnrolledDeviceRecord {
        device_id: join.device_id.to_owned(),
        hostname: join.hostname.to_owned(),
        profile: InstallProfile::Protected,
        essentials_floor_locked: true,
        state: ServerEnrolmentState::Admitted,
        origin: join.origin,
        key_id: Some(key_id.clone()),
        key_protection: join.key_protection,
        hardware_key_b64: join.hardware_key_b64.map(str::to_owned),
        hardware_serial_hmac: join.hardware_serial_hmac.map(str::to_owned),
        hardware_udid_hmac: join.hardware_udid_hmac.map(str::to_owned),
        enrolled_at: now,
    };
    let mut joined_rule = previous_rule.clone();
    joined_rule.record_join(
        RuleJoin {
            device_id: join.device_id.to_owned(),
            hostname: join.hostname.to_owned(),
            identity_summary: audit_text(join.identity_summary),
            subject: join.subject.map(audit_text),
            key_id: key_id.clone(),
            joined_at: now,
        },
        keep_joins,
    );
    let tenant = rt.tenant_mut(join.tenant_id);
    tenant
        .enrolled_devices
        .insert(record.device_id.clone(), record.clone());
    tenant
        .enrolment_rules
        .insert(joined_rule.id.clone(), joined_rule);
    let undo_runtime = |rt: &mut FederationRuntime| {
        let tenant = rt.tenant_mut(join.tenant_id);
        tenant.enrolled_devices.remove(join.device_id);
        tenant
            .enrolment_rules
            .insert(previous_rule.id.clone(), previous_rule.clone());
    };
    if let Err(err) = st.persist_runtime(&rt) {
        undo_runtime(&mut rt);
        if let Some(rb_err) = revert_admitted_store(st, &mut store, join.device_id, undo, &rollback)
        {
            return Err(api_internal(&format!(
                "{}; rollback failed: {rb_err}",
                err.0.message()
            )));
        }
        return Err(err);
    }
    let summary_text = match join.subject {
        Some(subject) => format!(
            "Enrolled `{}` through rule `{}` ({} as {})",
            audit_text(join.device_id),
            audit_text(&join.rule.name),
            audit_text(join.identity_summary),
            audit_text(subject),
        ),
        None => format!(
            "Enrolled `{}` through rule `{}` ({})",
            audit_text(join.device_id),
            audit_text(&join.rule.name),
            audit_text(join.identity_summary),
        ),
    };
    let rule_actor = AuditActor::service(format!("rule:{}", join.rule.id));
    let entry = audit_entry(
        join.audit_kind,
        &rule_actor,
        join.device_id,
        summary_text,
        join.tenant_id,
        now,
    );
    if let Err(err) = st.app.append_endpoint_audit(&mut store, &[entry]) {
        let mut rb_errors = Vec::new();
        undo_runtime(&mut rt);
        if let Err(rt_err) = st.persist_runtime(&rt) {
            tracing::error!(error = %rt_err.0.message(), "failed to roll back runtime rule join");
            rb_errors.push(rt_err.0.message().to_owned());
        }
        if let Some(store_rb) =
            revert_admitted_store(st, &mut store, join.device_id, undo, &rollback)
        {
            rb_errors.push(store_rb);
        }
        return Err(if rb_errors.is_empty() {
            api_internal(&err.message)
        } else {
            api_internal(&format!(
                "{}; rollback failed: {}",
                err.message,
                rb_errors.join("; ")
            ))
        });
    }
    st.app.bump_revision(CollectionKind::Devices);
    st.app.bump_revision(CollectionKind::AuditEvents);

    let cert = BootKeyCertificate {
        device_id: join.device_id.to_owned(),
        boot_id: join.boot_id.to_owned(),
        key_id,
        public_key_b64: join.public_key_b64.to_owned(),
        issued_at: now,
    };
    Ok(Json(EnrolmentDecisionResponse {
        device: record,
        cert: Some(cert),
        workload_spiffe_id: None,
        matched_rule_id: Some(join.rule.id.clone()),
    }))
}
