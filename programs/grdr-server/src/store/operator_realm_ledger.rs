// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Ledger hashing, checkpoint verification, KV sync, and initial seed state for the Operator Realm.

use grdr_crypto::{SigningKeypair, sha256_hex, verify_bytes};
use grdr_model::CodedError;
use jiff::Timestamp;
use uuid::Uuid;

use crate::store::CODE_STORE_IO;
use crate::store::kv::{DurableKv, Expect, KvError};
use crate::store::surfaces_types::{
    BackupDrillStateRecord, ConfigRevLifecycle, DrillLifecycle, OperatorConfigSnapshot,
    OperatorGovernanceState, OperatorRevisionRecord, TargetHealthLifecycle, TargetHealthRecord,
};

use super::{
    AuditSlot, GovernanceSlot, KEY_HEALTH_PROBE, KEY_OPERATOR_AUDIT_LOG, KEY_OPERATOR_STATE,
    NS_OPERATOR_AUDIT, NS_OPERATOR_GOVERNANCE, NS_OPERATOR_HEALTH, OPERATOR_AUDIT_GENESIS_DIGEST,
    OperatorAuditLedger, OperatorAuditRecord, OperatorAuditSpec, OperatorBackupVerification,
};

const OP_AUDIT_CHECKPOINT_DOMAIN: &str = "grdr.operator.audit-checkpoint.v1";

pub(super) fn default_genesis_digest() -> String {
    OPERATOR_AUDIT_GENESIS_DIGEST.to_owned()
}

pub(super) fn checkpoint_payload(rotated_count: u64, digest: &str) -> Vec<u8> {
    format!("{OP_AUDIT_CHECKPOINT_DOMAIN}|{rotated_count}|{digest}").into_bytes()
}

pub(super) fn append_ledger_entry(
    ledger: &mut OperatorAuditLedger,
    max_entries: usize,
    signing_key: &SigningKeypair,
    spec: &OperatorAuditSpec,
) -> OperatorAuditRecord {
    let prev_digest = ledger
        .entries
        .first()
        .map_or(ledger.head_checkpoint_digest.as_str(), |e| {
            e.chain_digest.as_str()
        });
    let id = format!("op_aud_{}", Uuid::now_v7().simple());
    let recorded_at = Timestamp::now();
    let digest_input = format!(
        "{prev_digest}|{id}|{recorded_at}|{}|{}|{}|{}",
        spec.kind, spec.actor, spec.target, spec.summary
    );
    let entry = OperatorAuditRecord {
        id,
        recorded_at,
        kind: spec.kind.clone(),
        actor: spec.actor.clone(),
        summary: spec.summary.clone(),
        target: spec.target.clone(),
        chain_digest: sha256_hex(digest_input.as_bytes()),
    };
    ledger.entries.insert(0, entry.clone());
    if ledger.entries.len() > max_entries {
        let evicted = ledger.entries.split_off(max_entries);
        if let Some(newest_evicted) = evicted.first() {
            ledger.head_checkpoint_digest = newest_evicted.chain_digest.clone();
            ledger.rotated_count = ledger
                .rotated_count
                .saturating_add(u64::try_from(evicted.len()).unwrap_or(u64::MAX));
            ledger.checkpoint_signature_b64 = Some(signing_key.sign_bytes(
                OP_AUDIT_CHECKPOINT_DOMAIN,
                &checkpoint_payload(ledger.rotated_count, &ledger.head_checkpoint_digest),
            ));
        }
    }
    entry
}

pub(super) fn verify_audit_chain(ledger: &OperatorAuditLedger, signing_key_b64: &str) -> bool {
    if ledger.rotated_count == 0 {
        if ledger.head_checkpoint_digest != OPERATOR_AUDIT_GENESIS_DIGEST {
            return false;
        }
    } else {
        let Some(sig) = ledger.checkpoint_signature_b64.as_deref() else {
            return false;
        };
        let payload = checkpoint_payload(ledger.rotated_count, &ledger.head_checkpoint_digest);
        if verify_bytes(signing_key_b64, OP_AUDIT_CHECKPOINT_DOMAIN, &payload, sig).is_err() {
            return false;
        }
    }
    let mut prev = ledger.head_checkpoint_digest.as_str();
    for entry in ledger.entries.iter().rev() {
        let input = format!(
            "{prev}|{}|{}|{}|{}|{}|{}",
            entry.id, entry.recorded_at, entry.kind, entry.actor, entry.target, entry.summary
        );
        if sha256_hex(input.as_bytes()) != entry.chain_digest {
            return false;
        }
        prev = entry.chain_digest.as_str();
    }
    true
}

pub(super) fn sync_governance_from_kv(
    kv: &DurableKv,
    slot: &mut GovernanceSlot,
) -> Result<(), CodedError> {
    let loaded = kv
        .get::<OperatorGovernanceState>(NS_OPERATOR_GOVERNANCE, KEY_OPERATOR_STATE)
        .map_err(kv_io_error)?
        .ok_or_else(missing_governance_err)?;
    slot.version = loaded.version;
    slot.state = loaded.value;
    Ok(())
}

pub(super) fn sync_audit_from_kv(kv: &DurableKv, slot: &mut AuditSlot) -> Result<(), CodedError> {
    match kv
        .get::<OperatorAuditLedger>(NS_OPERATOR_AUDIT, KEY_OPERATOR_AUDIT_LOG)
        .map_err(kv_io_error)?
    {
        Some(loaded) => {
            slot.version = loaded.version;
            slot.ledger = loaded.value;
        }
        None => {
            slot.version = 0;
            slot.ledger = OperatorAuditLedger::default();
        }
    }
    Ok(())
}

pub(super) fn rollback_governance_kv(
    kv: &DurableKv,
    written_version: u64,
    prev: &OperatorGovernanceState,
    slot: &mut GovernanceSlot,
) -> Result<(), CodedError> {
    match kv.put(
        NS_OPERATOR_GOVERNANCE,
        KEY_OPERATOR_STATE,
        Expect::Version(written_version),
        prev,
    ) {
        Ok(restored_version) => {
            slot.version = restored_version;
            slot.state = prev.clone();
        }
        Err(_) => {
            sync_governance_from_kv(kv, slot)?;
        }
    }
    Ok(())
}

pub(super) fn missing_governance_err() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "Operator governance record missing in relational KV.",
        "Restart server or inspect operator_kv storage.",
    )
}

pub(super) fn kv_io_error(err: KvError) -> CodedError {
    tracing::error!(error = ?err, "operator realm persistence operation failed");
    CodedError::new(
        CODE_STORE_IO,
        "Operator realm persistence operation failed.",
        "Inspect relational database state and retry.",
    )
}

pub(super) fn seeded_operator_governance(now: Timestamp) -> OperatorGovernanceState {
    let baseline = OperatorConfigSnapshot {
        revision_id: "cfg-rev-1".to_owned(),
        version: 1,
        capture_level: "metadata-only".to_owned(),
        privacy_profile: "standard".to_owned(),
        retention_preset: "default".to_owned(),
        hot_days: 30,
        activity_days: 184,
        decision_days: 396,
        audit_days: 396,
        otlp_enabled: false,
        release_channel: "stable".to_owned(),
        summary: "Initial applied operator runtime profile".to_owned(),
    };

    OperatorGovernanceState {
        current: baseline.clone(),
        revisions: vec![OperatorRevisionRecord {
            revision_id: "cfg-rev-1".to_owned(),
            version: 1,
            state: ConfigRevLifecycle::Applied,
            author: "system".to_owned(),
            summary: baseline.summary.clone(),
            created_at: now.to_string(),
            applied_at: Some(now.to_string()),
            diff_lines: Vec::new(),
            config: baseline,
        }],
        target_upgrade_version: "0.2.0".to_owned(),
        targets: vec![
            TargetHealthRecord {
                id: "target-relational".to_owned(),
                name: "Primary relational store".to_owned(),
                tier: 0,
                kind: "Tier 0 core".to_owned(),
                status: TargetHealthLifecycle::Healthy,
                circuit_state: "closed".to_owned(),
                failure_count: 0,
                latency_ms: 4,
                detail: "SQLite / PostgreSQL lease active with write fencing".to_owned(),
                last_checked_at: now.to_string(),
            },
            TargetHealthRecord {
                id: "target-lake-blob".to_owned(),
                name: "Encrypted archive & blob lake".to_owned(),
                tier: 1,
                kind: "Tier 1 storage".to_owned(),
                status: TargetHealthLifecycle::Healthy,
                circuit_state: "closed".to_owned(),
                failure_count: 0,
                latency_ms: 11,
                detail: "Operator ledger and KV persistence active".to_owned(),
                last_checked_at: now.to_string(),
            },
            TargetHealthRecord {
                id: "target-otlp-fanout".to_owned(),
                name: "OTLP telemetry fan-out".to_owned(),
                tier: 2,
                kind: "Tier 2 exporter".to_owned(),
                status: TargetHealthLifecycle::Degraded,
                circuit_state: "half_open".to_owned(),
                failure_count: 2,
                latency_ms: 84,
                detail: "Collector endpoint disabled in operator runtime configuration".to_owned(),
                last_checked_at: now.to_string(),
            },
        ],
        drills: vec![BackupDrillStateRecord {
            drill_id: "drill-seed-01".to_owned(),
            kind: "backup".to_owned(),
            status: DrillLifecycle::Passed,
            snapshot_digest: sha256_hex(b"grdr-seed-backup-drill"),
            record_count: 5,
            verified_tables: 3,
            duration_ms: 12,
            executed_at: now.to_string(),
            actor: "system".to_owned(),
            note: "Initial baseline snapshot verification".to_owned(),
        }],
    }
}

pub(super) fn verify_kv_roundtrip_sync(kv: &DurableKv) -> Result<(), String> {
    let state = match kv.get::<OperatorGovernanceState>(NS_OPERATOR_GOVERNANCE, KEY_OPERATOR_STATE)
    {
        Ok(Some(v)) => v,
        Ok(None) => return Err("Operator governance record missing in relational KV".into()),
        Err(err) => {
            tracing::warn!("operator governance KV probe read failed: {err:?}");
            return Err("Operator relational KV read check failed".into());
        }
    };
    if state.value.current.revision_id.is_empty() {
        return Err("Operator governance record failed validation".into());
    }
    let probe_token = format!("probe-{}", Uuid::now_v7().simple());
    if let Err(err) = kv.put(
        NS_OPERATOR_HEALTH,
        KEY_HEALTH_PROBE,
        Expect::Any,
        &probe_token,
    ) {
        tracing::warn!("operator scratch KV probe write failed: {err:?}");
        return Err("Operator relational KV write check failed".into());
    }
    let read_back = match kv.get::<String>(NS_OPERATOR_HEALTH, KEY_HEALTH_PROBE) {
        Ok(val) => val,
        Err(err) => {
            tracing::warn!("operator scratch KV probe readback failed: {err:?}");
            let _ = kv.delete(NS_OPERATOR_HEALTH, KEY_HEALTH_PROBE);
            return Err("Operator relational KV roundtrip check failed".into());
        }
    };
    let _ = kv.delete(NS_OPERATOR_HEALTH, KEY_HEALTH_PROBE);
    if read_back.map(|v| v.value) != Some(probe_token) {
        return Err("Operator relational KV roundtrip verification mismatch".into());
    }
    Ok(())
}

pub(super) fn verify_audit_ledger_sync(
    kv: &DurableKv,
    signing_key: &SigningKeypair,
    mem_ledger: &OperatorAuditLedger,
) -> Result<(), String> {
    let pub_b64 = signing_key.public_key_b64();
    if !verify_audit_chain(mem_ledger, &pub_b64) {
        return Err("Operator audit ledger chain verification failed".into());
    }
    match kv.get::<OperatorAuditLedger>(NS_OPERATOR_AUDIT, KEY_OPERATOR_AUDIT_LOG) {
        Ok(Some(stored)) => {
            if !verify_audit_chain(&stored.value, &pub_b64) {
                return Err("Stored operator audit ledger chain verification failed".into());
            }
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(err) => {
            tracing::warn!("operator audit KV verification failed: {err:?}");
            Err("Operator audit KV read check failed".into())
        }
    }
}

pub(super) fn verify_backup_metadata_sync(
    kv: &DurableKv,
    signing_key: &SigningKeypair,
    gov: &OperatorGovernanceState,
    audit: &OperatorAuditLedger,
) -> Result<OperatorBackupVerification, CodedError> {
    let gov_bytes = serde_json::to_vec(gov).map_err(|err| {
        tracing::error!(error = ?err, "operator state drill serialization failed");
        CodedError::new(
            CODE_STORE_IO,
            "Operator state serialization failed for drill verification.",
            "Check operator state consistency and retry.",
        )
    })?;
    let audit_bytes = serde_json::to_vec(&audit.entries).map_err(|err| {
        tracing::error!(error = ?err, "operator audit ledger drill serialization failed");
        CodedError::new(
            CODE_STORE_IO,
            "Operator audit ledger serialization failed for drill verification.",
            "Check operator audit ledger consistency and retry.",
        )
    })?;
    let mut combined = Vec::with_capacity(gov_bytes.len().saturating_add(audit_bytes.len()));
    combined.extend_from_slice(&gov_bytes);
    combined.extend_from_slice(&audit_bytes);
    let snapshot_digest = sha256_hex(&combined);
    let roundtrip_ok = serde_json::from_slice::<OperatorGovernanceState>(&gov_bytes).is_ok()
        && serde_json::from_slice::<Vec<OperatorAuditRecord>>(&audit_bytes).is_ok();
    let storage_ok = verify_kv_roundtrip_sync(kv).is_ok()
        && verify_audit_ledger_sync(kv, signing_key, audit).is_ok();

    let table_flags = [
        !gov.revisions.is_empty(),
        !gov.targets.is_empty(),
        !gov.drills.is_empty(),
        !audit.entries.is_empty(),
    ];
    let verified_tables =
        u32::try_from(table_flags.into_iter().filter(|b| *b).count()).unwrap_or(u32::MAX);
    let total_records = gov
        .revisions
        .len()
        .saturating_add(gov.targets.len())
        .saturating_add(gov.drills.len())
        .saturating_add(audit.entries.len())
        .saturating_add(1);
    let record_count = u32::try_from(total_records).unwrap_or(u32::MAX);

    Ok(OperatorBackupVerification {
        snapshot_digest,
        record_count,
        verified_tables,
        roundtrip_ok,
        storage_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_rotation_and_tamper_detection_verify_cleanly() {
        let key = SigningKeypair::from_seed([7_u8; 32]);
        let pk_b64 = key.public_key_b64();
        let mut ledger = OperatorAuditLedger::default();

        for i in 0..5_usize {
            append_ledger_entry(
                &mut ledger,
                3,
                &key,
                &OperatorAuditSpec {
                    actor: "op-admin".into(),
                    kind: "operator.test".into(),
                    summary: format!("event {i}"),
                    target: "cfg-rev-1".into(),
                },
            );
        }
        assert_eq!(ledger.entries.len(), 3);
        assert_eq!(ledger.rotated_count, 2);
        assert!(verify_audit_chain(&ledger, &pk_b64));

        // Tampering an in-window entry fails verification.
        let mut tampered_entry = ledger.clone();
        tampered_entry.entries[0].summary = "forged".into();
        assert!(!verify_audit_chain(&tampered_entry, &pk_b64));

        // Tampering rotated_count or checkpoint signature fails verification.
        let mut tampered_count = ledger.clone();
        tampered_count.rotated_count = 1;
        assert!(!verify_audit_chain(&tampered_count, &pk_b64));

        let mut missing_sig = ledger;
        missing_sig.checkpoint_signature_b64 = None;
        assert!(!verify_audit_chain(&missing_sig, &pk_b64));
    }

    #[test]
    fn kv_io_error_strips_internal_debug_details() {
        let err = kv_io_error(KvError::Storage(CodedError::new(
            "GRDR-TEST-0001",
            "secret internal db err",
            "none",
        )));
        assert!(!err.message.contains("Storage"));
        assert!(!err.message.contains("secret internal"));
    }
}
