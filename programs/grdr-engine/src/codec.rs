// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Wire/model conversions, verified bundle construction, and authored record serialization.

use grdr_core::detect::types::DetectState;
use grdr_core::policy::{
    CompileOptions, EngineSnapshot, VerifiedBundle, compile_down_claude_code, compile_down_codex,
    compile_packs_with_options, essentials_pack, render_claude_settings_json,
    render_codex_requirements_toml,
};
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, ContainmentRecord, ControlPoint, DecisionReceipt,
    Finding, Grant, IdentityMode, InstallProfile, Mode, PolicyPack, ProvenanceSource,
    SignatureStatus, TrustedKeyInfo, Verdict, verify_grant, verify_pack,
};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{
    EngineAuthoredRecord, EngineForwardFrame, WireActionClass, WireControlPoint,
    WireProvenanceSource, WireVerdict,
};
use jiff::Timestamp;

use crate::types::{
    CompiledDownPayload, EngineError, PersistedEngineSnapshot, RECORD_LANE_CONFIG,
    RECORD_LANE_DECISION, RECORD_LANE_DETECTION, RECORD_LANE_SPINE, RECORD_LANE_STATE,
    RECORD_TYPE_ACTION_ATTEMPT, RECORD_TYPE_COMPILED_DOWN, RECORD_TYPE_DETECTION_FINDING,
    RECORD_TYPE_ENGINE_SNAPSHOT, RECORD_TYPE_UNSIGNED_RECEIPT,
};

pub(crate) fn build_verified_bundle(
    bundle_id: String,
    version: String,
    packs: Vec<PolicyPack>,
    install_profile: InstallProfile,
    device_max_grade: ApprovalGrade,
) -> Result<VerifiedBundle, EngineError> {
    let layers = Vec::new();
    let hash = VerifiedBundle::compute_bundle_hash(
        &packs,
        &layers,
        IdentityMode::Named,
        install_profile,
        false,
        device_max_grade,
    );
    VerifiedBundle::new_verified(
        bundle_id,
        hash,
        version,
        packs,
        layers,
        IdentityMode::Named,
        install_profile,
        false,
        device_max_grade,
        Vec::new(),
    )
    .map_err(|err| EngineError::InvalidBundle(format!("bundle validation failed: {err}")))
}

pub(crate) fn session_labels_from_snapshot(
    snap: &EngineSnapshot,
    session_key: &str,
) -> Vec<String> {
    if session_key.trim().is_empty() {
        return Vec::new();
    }
    snap.sessions
        .iter()
        .find(|entry| entry.session_id == session_key)
        .map(|entry| {
            let mut labels = entry.labels.clone();
            labels.extend(entry.inherited_labels.iter().copied());
            let mut extra_labels = entry.extra_labels.clone();
            extra_labels.extend(entry.inherited_extra_labels.iter().cloned());
            grdr_core::session::file_labels::collect_enforcing_labels_from_parts(
                &labels,
                &extra_labels,
                &entry.taint,
                entry.breaker_state,
            )
            .into_iter()
            .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn encode_core_records(
    attempt: &ActionAttempt,
    unsigned_receipt: &DecisionReceipt,
    findings: &[Finding],
) -> Result<Vec<EngineAuthoredRecord>, EngineError> {
    let receipt_json = serde_json::to_vec(unsigned_receipt)
        .map_err(|err| EngineError::ProtocolError(format!("serialize unsigned receipt: {err}")))?;
    let attempt_json = serde_json::to_vec(attempt)
        .map_err(|err| EngineError::ProtocolError(format!("serialize attempt: {err}")))?;
    let mut records = Vec::with_capacity(findings.len().saturating_add(4));
    records.push(EngineAuthoredRecord {
        lane: RECORD_LANE_DECISION.to_owned(),
        record_type: RECORD_TYPE_UNSIGNED_RECEIPT.to_owned(),
        session_id: attempt.session_id.clone(),
        payload: receipt_json,
    });
    records.push(EngineAuthoredRecord {
        lane: RECORD_LANE_SPINE.to_owned(),
        record_type: RECORD_TYPE_ACTION_ATTEMPT.to_owned(),
        session_id: attempt.session_id.clone(),
        payload: attempt_json,
    });
    for finding in findings {
        let payload = serde_json::to_vec(finding).map_err(|err| {
            EngineError::ProtocolError(format!("serialize detection finding: {err}"))
        })?;
        records.push(EngineAuthoredRecord {
            lane: RECORD_LANE_DETECTION.to_owned(),
            record_type: RECORD_TYPE_DETECTION_FINDING.to_owned(),
            session_id: attempt.session_id.clone(),
            payload,
        });
    }
    Ok(records)
}

pub(crate) fn build_attempt(
    fwd: &EngineForwardFrame,
    default_device_id: &str,
    hostname: &str,
    now: Timestamp,
) -> Result<ActionAttempt, EngineError> {
    let action_class = decode_action_class(fwd.action_class)?;
    let control_point = decode_control_point(fwd.control_point)?;
    let provenance = resolve_forward_provenance(control_point, fwd.provenance)?;
    let resolved_target = grdr_wire::messages::resolved_decision_target(
        action_class,
        &fwd.target,
        &fwd.command_line,
        &fwd.summary,
        &fwd.cwd,
    )
    .into_owned();
    let summary = if !fwd.summary.trim().is_empty() {
        fwd.summary.clone()
    } else if !fwd.tool_name.trim().is_empty() {
        fwd.tool_name.clone()
    } else {
        resolved_target.clone()
    };
    let device_id = if fwd.device_id.trim().is_empty() {
        default_device_id.to_owned()
    } else {
        fwd.device_id.clone()
    };
    let derived_session = if !fwd.session_id.trim().is_empty() {
        fwd.session_id.trim().to_owned()
    } else if !fwd.resolved_root_session.trim().is_empty() {
        fwd.resolved_root_session.trim().to_owned()
    } else if !fwd.parent_session_id.trim().is_empty() {
        fwd.parent_session_id.trim().to_owned()
    } else if let Some(pid) = fwd.peer_pid {
        format!(
            "obs-pid:{}:{}:{}",
            fwd.peer_boot_id,
            pid,
            fwd.peer_started_at_ticks.unwrap_or(0)
        )
    } else {
        format!("obs-req:{}", fwd.request_id)
    };
    Ok(ActionAttempt {
        id: if fwd.attempt_id.is_empty() {
            fwd.request_id.clone()
        } else {
            fwd.attempt_id.clone()
        },
        session_id: derived_session,
        device_id,
        device_name: if fwd.device_name.is_empty() {
            hostname.to_owned()
        } else {
            fwd.device_name.clone()
        },
        agent_name: fwd.agent.clone(),
        action_class,
        control_point,
        target: resolved_target,
        summary,
        timestamp: now,
        provenance,
        attributes: fwd.attributes.clone(),
        ..ActionAttempt::default()
    })
}

pub(crate) const fn map_verdict_to_wire(verdict: Verdict) -> WireVerdict {
    match verdict {
        Verdict::Allow => WireVerdict::Allow,
        Verdict::Modify | Verdict::StepUp | Verdict::Defer => WireVerdict::Ask,
        Verdict::Deny => WireVerdict::Block,
    }
}

pub(crate) fn decode_hex_32(hex: &str) -> Result<[u8; 32], EngineError> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != 64 {
        return Err(EngineError::InvalidBundle(format!(
            "expected 64-char hex snapshot key, got {} bytes",
            bytes.len()
        )));
    }
    let mut key = [0u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| EngineError::InvalidBundle("non-UTF8 hex snapshot key".to_owned()))?;
        let val = u8::from_str_radix(pair, 16).map_err(|_| {
            EngineError::InvalidBundle("invalid hex digit in snapshot key".to_owned())
        })?;
        if let Some(slot) = key.get_mut(idx) {
            *slot = val;
        }
    }
    if key == [0u8; 32] {
        return Err(EngineError::InvalidBundle(
            "snapshot key must not be all zeros".to_owned(),
        ));
    }
    Ok(key)
}

fn decode_action_class(raw: i32) -> Result<ActionClass, EngineError> {
    WireActionClass::from_wire_i32(raw)
        .and_then(WireActionClass::to_model)
        .ok_or_else(|| EngineError::ProtocolError(format!("invalid WireActionClass {raw}")))
}

fn decode_control_point(raw: i32) -> Result<ControlPoint, EngineError> {
    WireControlPoint::from_wire_i32(raw)
        .and_then(WireControlPoint::to_model)
        .ok_or_else(|| EngineError::ProtocolError(format!("invalid WireControlPoint {raw}")))
}

fn resolve_forward_provenance(
    control_point: ControlPoint,
    raw_provenance: i32,
) -> Result<ProvenanceSource, EngineError> {
    let requested = match WireProvenanceSource::try_from(raw_provenance) {
        Ok(WireProvenanceSource::Unspecified) => {
            return Ok(match control_point {
                ControlPoint::Sensor => ProvenanceSource::Observed,
                ControlPoint::Hook | ControlPoint::Connector => ProvenanceSource::Claimed,
                ControlPoint::Proxy
                | ControlPoint::McpBroker
                | ControlPoint::Gateway
                | ControlPoint::Sandbox
                | ControlPoint::Browser => ProvenanceSource::Unverified,
            });
        }
        Ok(value) => value.to_model().ok_or_else(|| {
            EngineError::ProtocolError(format!("invalid WireProvenanceSource {raw_provenance}"))
        })?,
        Err(_) => {
            return Err(EngineError::ProtocolError(format!(
                "invalid WireProvenanceSource {raw_provenance}"
            )));
        }
    };
    let ceiling = ProvenanceSource::from_verified_source(control_point);
    Ok(
        if requested == ceiling || requested.evidence_grade() < ceiling.evidence_grade() {
            requested
        } else {
            ceiling
        },
    )
}

pub(crate) fn decode_and_verify_packs(
    pack_blobs: &[Vec<u8>],
    max_blob_bytes: usize,
    trusted_keys: &[TrustedKeyInfo],
    enforce_signatures: bool,
) -> Result<Vec<PolicyPack>, EngineError> {
    let essentials = essentials_pack();
    let mut packs = Vec::with_capacity(pack_blobs.len().saturating_add(1));
    packs.push(essentials.clone());
    for raw in pack_blobs {
        if raw.len() > max_blob_bytes {
            return Err(EngineError::InvalidBundle(format!(
                "pack blob {} exceeds {max_blob_bytes} bytes",
                raw.len()
            )));
        }
        let mut pack: PolicyPack = serde_json::from_slice(raw)
            .map_err(|err| EngineError::InvalidBundle(format!("decode pack: {err}")))?;
        if pack.id == essentials.id {
            if pack.signature.is_some() || pack.key_id.is_some() {
                if verify_pack(&pack, trusted_keys) != SignatureStatus::Verified {
                    return Err(EngineError::InvalidBundle(format!(
                        "pack `{}` signature invalid or untrusted",
                        pack.id
                    )));
                }
                for ess_rule in &essentials.rules {
                    if ess_rule.locked {
                        let valid_locked = pack
                            .rules
                            .iter()
                            .find(|r| r.id == ess_rule.id)
                            .is_some_and(|r| r.mode >= ess_rule.mode && r.enabled);
                        if !valid_locked {
                            return Err(EngineError::InvalidBundle(format!(
                                "essentials locked rule `{}` cannot be weakened",
                                ess_rule.id
                            )));
                        }
                    }
                }
                pack.key_id = None;
                pack.signature = None;
                if let Some(slot) = packs.first_mut() {
                    *slot = pack;
                }
            }
            continue;
        }
        let must_verify = enforce_signatures
            || !trusted_keys.is_empty()
            || pack.key_id.is_some()
            || pack.signature.is_some();
        if must_verify && verify_pack(&pack, trusted_keys) != SignatureStatus::Verified {
            return Err(EngineError::InvalidBundle(format!(
                "pack `{}` signature invalid or untrusted",
                pack.id
            )));
        }
        // `essentials_pack` has no embedded signature, so `VerifiedBundle` stays unsigned after
        // per-pack Ed25519 checks succeed above.
        pack.key_id = None;
        pack.signature = None;
        packs.push(pack);
    }
    Ok(packs)
}

pub(crate) fn decode_and_verify_grants(
    grant_blobs: &[Vec<u8>],
    max_blob_bytes: usize,
    trusted_keys: &[TrustedKeyInfo],
    enforce_signatures: bool,
) -> Result<Vec<Grant>, EngineError> {
    let mut grants = Vec::with_capacity(grant_blobs.len());
    for raw in grant_blobs {
        if raw.len() > max_blob_bytes {
            return Err(EngineError::InvalidBundle(format!(
                "grant blob {} exceeds {max_blob_bytes} bytes",
                raw.len()
            )));
        }
        let mut grant: Grant = serde_json::from_slice(raw)
            .map_err(|err| EngineError::InvalidBundle(format!("decode grant: {err}")))?;
        let must_verify = enforce_signatures
            || !trusted_keys.is_empty()
            || grant.key_id.is_some()
            || grant.signature.is_some();
        if must_verify && verify_grant(&grant, trusted_keys) != SignatureStatus::Verified {
            return Err(EngineError::InvalidBundle(format!(
                "grant `{}` signature invalid or untrusted",
                grant.grant_id
            )));
        }
        grant.key_id = None;
        grant.signature = None;
        grants.push(grant);
    }
    Ok(grants)
}

pub(crate) fn decode_containments(
    blobs: &[Vec<u8>],
    max_blob_bytes: usize,
) -> Result<Vec<ContainmentRecord>, EngineError> {
    let limits =
        grdr_model::proto_conv::containment_limits().map_err(EngineError::InvalidBundle)?;
    if blobs.len() > limits.max_records {
        return Err(EngineError::InvalidBundle(format!(
            "containment blob count {} exceeds limit {}",
            blobs.len(),
            limits.max_records
        )));
    }
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut records = Vec::with_capacity(blobs.len());
    for raw in blobs {
        if raw.len() > max_blob_bytes {
            return Err(EngineError::InvalidBundle(format!(
                "containment blob {} exceeds {max_blob_bytes} bytes",
                raw.len()
            )));
        }
        let record: ContainmentRecord = serde_json::from_slice(raw)
            .map_err(|err| EngineError::InvalidBundle(format!("decode containment: {err}")))?;
        record
            .validate_invariants(limits.max_record_acks, limits.max_id_bytes)
            .map_err(EngineError::InvalidBundle)?;
        if !seen_ids.insert(record.id.clone()) {
            return Err(EngineError::InvalidBundle(format!(
                "duplicate containment id `{}`",
                record.id
            )));
        }
        records.push(record);
    }
    Ok(records)
}

pub(crate) fn grants_require_scrub(live_grants: &[Grant], incoming_grants: &[Grant]) -> bool {
    for live in live_grants {
        let Some(next) = incoming_grants.iter().find(|g| g.grant_id == live.grant_id) else {
            return true;
        };
        if next != live {
            return true;
        }
    }
    false
}

pub(crate) fn scrub_grants_bundle(
    install_profile: InstallProfile,
) -> Result<VerifiedBundle, EngineError> {
    let empty_pack = PolicyPack {
        id: "grdr.scrub".to_owned(),
        name: "Grant Reconciliation Scrub".to_owned(),
        description: String::new(),
        version: "0.0.0".to_owned(),
        channel: "internal".to_owned(),
        rules: Vec::new(),
        declared_reads: Default::default(),
        key_id: None,
        signature: None,
    };
    build_verified_bundle(
        "scrub-grants".to_owned(),
        "scrub".to_owned(),
        vec![empty_pack],
        install_profile,
        ApprovalGrade::G0,
    )
}

pub(crate) fn resolve_bundle_detect_modes(
    default_mode: Mode,
    packs: &[PolicyPack],
) -> (Mode, std::collections::BTreeMap<String, Mode>) {
    let mut pack_mode: Option<Mode> = None;
    let mut overrides = std::collections::BTreeMap::new();
    for pack in packs {
        for rule in &pack.rules {
            let effective = if rule.enabled { rule.mode } else { Mode::Off };
            if rule.id == "grdr.det.core" || rule.id == "detect.core" {
                pack_mode = Some(pack_mode.map_or(effective, |prev| prev.max(effective)));
            } else if rule.id.starts_with("grdr.det.") || rule.id.starts_with("detect.") {
                overrides.insert(rule.id.clone(), effective);
            }
        }
    }
    (pack_mode.unwrap_or(default_mode), overrides)
}

pub(crate) fn build_compiled_down_payload(
    bundle: &VerifiedBundle,
    containments: &[ContainmentRecord],
    default_device_id: &str,
    now_wall: Timestamp,
) -> Result<CompiledDownPayload, EngineError> {
    let compiled = compile_packs_with_options(
        bundle.packs(),
        containments,
        "system",
        default_device_id,
        &CompileOptions::default(),
        now_wall,
    )
    .map_err(|err| EngineError::InvalidBundle(format!("compile-down bundle failed: {err}")))?;
    let claude = compile_down_claude_code(bundle.packs(), &compiled.active_rules);
    let codex = compile_down_codex(bundle.packs(), &compiled.active_rules);
    let claude_rules = claude.compiled_rule_ids.len();
    let codex_rules = codex.compiled_rule_ids.len();
    Ok(CompiledDownPayload {
        bundle_hash: bundle.bundle_hash().to_owned(),
        claude_settings_json: render_claude_settings_json(&claude),
        codex_requirements_toml: render_codex_requirements_toml(&codex),
        claude_rules,
        codex_rules,
    })
}

pub(crate) fn encode_persisted_snapshot_bytes(
    snap: &EngineSnapshot,
    detect_state: DetectState,
    device_max_grade: ApprovalGrade,
    min_snap_cap: usize,
) -> Result<Vec<u8>, EngineError> {
    let limits = embedded_limits().map_err(|err| EngineError::IpcFrame(err.to_string()))?;
    let max_snap_bytes = (limits.max_frame_bytes / 2).max(min_snap_cap);
    let envelope = PersistedEngineSnapshot {
        policy: snap.clone(),
        detect: detect_state,
        device_max_grade,
    };
    let payload = serde_json::to_vec(&envelope)
        .map_err(|err| EngineError::ProtocolError(format!("serialize engine snapshot: {err}")))?;
    if payload.len() > max_snap_bytes {
        return Err(EngineError::ProtocolError(format!(
            "engine snapshot payload {} exceeds {} byte cap",
            payload.len(),
            max_snap_bytes
        )));
    }
    Ok(payload)
}

pub(crate) fn encode_state_and_config_records(
    pending_compiled_down: &mut Option<CompiledDownPayload>,
    snap: &EngineSnapshot,
    detect_state: DetectState,
    device_max_grade: ApprovalGrade,
    last_snapshot_seq: &mut u64,
    min_snap_cap: usize,
    out: &mut Vec<EngineAuthoredRecord>,
) -> Result<(), EngineError> {
    if let Some(compiled) = pending_compiled_down.take() {
        let payload = serde_json::to_vec(&compiled)
            .map_err(|err| EngineError::ProtocolError(format!("serialize compiled_down: {err}")))?;
        out.push(EngineAuthoredRecord {
            lane: RECORD_LANE_CONFIG.to_owned(),
            record_type: RECORD_TYPE_COMPILED_DOWN.to_owned(),
            session_id: "system".to_owned(),
            payload,
        });
    }
    if snap.session_state_seq != *last_snapshot_seq {
        let payload =
            encode_persisted_snapshot_bytes(snap, detect_state, device_max_grade, min_snap_cap)?;
        *last_snapshot_seq = snap.session_state_seq;
        out.push(EngineAuthoredRecord {
            lane: RECORD_LANE_STATE.to_owned(),
            record_type: RECORD_TYPE_ENGINE_SNAPSHOT.to_owned(),
            session_id: "system".to_owned(),
            payload,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use grdr_crypto::SigningKeypair;
    use grdr_model::{KeyPurpose, SigningKeypairExt as _};

    use super::*;

    fn signed_pack_blob(signer: &SigningKeypair) -> Vec<u8> {
        let mut pack = essentials_pack();
        pack.id = "pack.signed-by-someone".to_owned();
        signer.sign_pack(&mut pack).expect("sign pack");
        serde_json::to_vec(&pack).expect("encode pack")
    }

    #[test]
    fn an_engine_bundle_pack_needs_a_key_trusted_for_policy_bundles() {
        let signer = SigningKeypair::generate().expect("keygen");
        let blob = signed_pack_blob(&signer);
        let decode = |purposes: &[KeyPurpose]| {
            decode_and_verify_packs(
                std::slice::from_ref(&blob),
                1 << 20,
                &[signer.public_info_for(purposes)],
                true,
            )
        };
        assert!(
            decode(&[KeyPurpose::KernelObject]).is_err(),
            "the kernel-object key signed an engine bundle pack"
        );
        assert!(decode(&[KeyPurpose::Grant, KeyPurpose::OrgIntel]).is_err());
        assert!(decode(&[]).is_err());
        assert!(decode(&[KeyPurpose::PolicyBundle]).is_ok());
    }

    #[test]
    fn bundle_detect_modes_keeps_pack_mode_separate_from_per_rule_overrides() {
        let mut pack = essentials_pack();
        let mut per_rule = pack.rules.first().expect("seed rule").clone();
        per_rule.id = "grdr.det.core.r01.agent-control-write".to_owned();
        per_rule.mode = Mode::Block;
        per_rule.enabled = true;
        let mut disabled_rule = per_rule.clone();
        disabled_rule.id = "grdr.det.core.r02.grdr-control-tamper".to_owned();
        disabled_rule.enabled = false;
        disabled_rule.mode = Mode::Watch;
        pack.rules = vec![per_rule, disabled_rule];

        let (pack_mode, overrides) = resolve_bundle_detect_modes(Mode::Watch, &[pack]);
        assert_eq!(pack_mode, Mode::Watch);
        assert_eq!(
            overrides.get("grdr.det.core.r01.agent-control-write"),
            Some(&Mode::Block)
        );
        assert_eq!(
            overrides.get("grdr.det.core.r02.grdr-control-tamper"),
            Some(&Mode::Off)
        );
    }

    #[test]
    fn build_attempt_preserves_explicit_provenance_without_promoting_proxy_claimed() {
        let now = Timestamp::UNIX_EPOCH;
        for wire_cp in [
            WireControlPoint::Proxy,
            WireControlPoint::McpBroker,
            WireControlPoint::Gateway,
        ] {
            let claimed_fwd = EngineForwardFrame {
                request_id: "req-claimed".to_owned(),
                attempt_id: "att-claimed".to_owned(),
                agent: "claude-code".to_owned(),
                control_point: wire_cp as i32,
                action_class: WireActionClass::DataFlow as i32,
                session_id: "sess-1".to_owned(),
                target: "otlp://traces/json".to_owned(),
                provenance: WireProvenanceSource::Claimed as i32,
                ..EngineForwardFrame::default()
            };
            let attempt = build_attempt(&claimed_fwd, "dev-1", "host", now).expect("claimed");
            assert_eq!(attempt.provenance, ProvenanceSource::Claimed);

            let unspecified_fwd = EngineForwardFrame {
                provenance: WireProvenanceSource::Unspecified as i32,
                ..claimed_fwd.clone()
            };
            let attempt =
                build_attempt(&unspecified_fwd, "dev-1", "host", now).expect("unspecified");
            assert_eq!(attempt.provenance, ProvenanceSource::Unverified);

            let mediated_fwd = EngineForwardFrame {
                provenance: WireProvenanceSource::Mediated as i32,
                ..claimed_fwd
            };
            let attempt = build_attempt(&mediated_fwd, "dev-1", "host", now).expect("mediated");
            assert_eq!(attempt.provenance, ProvenanceSource::Mediated);
        }

        let hook_escalation = EngineForwardFrame {
            request_id: "req-hook".to_owned(),
            attempt_id: "att-hook".to_owned(),
            agent: "claude-code".to_owned(),
            control_point: WireControlPoint::Connector as i32,
            action_class: WireActionClass::DataFlow as i32,
            session_id: "sess-1".to_owned(),
            target: "otlp://traces/json".to_owned(),
            provenance: WireProvenanceSource::Mediated as i32,
            ..EngineForwardFrame::default()
        };
        let attempt = build_attempt(&hook_escalation, "dev-1", "host", now).expect("connector");
        assert_eq!(attempt.control_point, ControlPoint::Connector);
        assert_eq!(attempt.provenance, ProvenanceSource::Claimed);
    }
}
