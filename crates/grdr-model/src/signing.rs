// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Domain-separated Ed25519 signing and verification helpers for policy packs, grants, receipts, and floor tables.

use std::collections::BTreeSet;

use grdr_crypto::{
    CryptoError, DSSE_SIGNATURE_DOMAIN, SigningKeypair, domain_sha256_hex, dsse_pae, verify_bytes,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    ActionClass, ApprovalGrade, CompiledFloorRule, CompiledFloorTable, ControlPoint,
    DecisionReceipt, Grant, GrantScope, KeyPurpose, Mode, PolicyPack, PolicyRule, RuleMatch,
    SignatureStatus, TrustedKeyInfo, Verdict,
};

const PACK_PAYLOAD_TYPE: &str = "application/vnd.grdr.policy-pack+json";
const DOMAIN_GRANT: &str = "grant";
const DOMAIN_RECEIPT: &str = "decision_receipt";
const DOMAIN_FLOOR: &str = "compiled_floor_table";

#[derive(PartialEq, Eq, Serialize)]
struct CanonicalRule<'a> {
    id: &'a str,
    title: &'a str,
    description: &'a str,
    mode: Mode,
    min_grade: ApprovalGrade,
    enabled: bool,
    locked: bool,
    matcher: &'a RuleMatch,
    reason_template: &'a str,
    cedar: Option<&'a str>,
}

#[derive(Serialize)]
struct CanonicalPack<'a> {
    id: &'a str,
    name: &'a str,
    description: &'a str,
    version: &'a str,
    channel: &'a str,
    rules: Vec<CanonicalRule<'a>>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    declared_reads: &'a BTreeSet<String>,
}

#[derive(Serialize)]
struct CanonicalGrant<'a> {
    grant_id: &'a str,
    rule_id: &'a str,
    session_id: &'a str,
    device_id: &'a str,
    action_class: ActionClass,
    target_pattern: &'a str,
    scope: GrantScope,
    grade: ApprovalGrade,
    granted_at: Timestamp,
    expires_at: Option<Timestamp>,
    remaining_uses: Option<u32>,
    note: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReceiptReplayContext {
    pub provenance: Option<String>,
    pub session_state_seq: Option<u64>,
    pub bundle_digest: Option<String>,
}

#[derive(Serialize)]
struct CanonicalReceipt<'a> {
    receipt_id: &'a str,
    attempt_id: &'a str,
    session_id: &'a str,
    device_id: &'a str,
    agent_name: &'a str,
    action_class: ActionClass,
    control_point: ControlPoint,
    target: &'a str,
    verdict: Verdict,
    would_be: Option<Verdict>,
    rule_id: Option<&'a str>,
    pack_id: Option<&'a str>,
    mode_applied: Option<Mode>,
    grant_id: Option<&'a str>,
    reason: &'a str,
    next_step: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_action: Option<&'a crate::policy::ReceiptResponseAction>,
    receipt_digest: &'a str,
    decided_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_state_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_digest: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    claimed_session_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_session_id: Option<&'a str>,
}

#[derive(Serialize)]
struct CanonicalFloorTable<'a> {
    version: u32,
    compiled_at: Timestamp,
    rules: &'a [CompiledFloorRule],
}

pub trait SigningKeypairExt {
    /// The key for every purpose but `KernelObject`; for test fixtures.
    #[cfg(any(test, feature = "testkit"))]
    fn public_info(&self) -> TrustedKeyInfo;
    fn public_info_for(&self, purposes: &[KeyPurpose]) -> TrustedKeyInfo;
    fn sign_pack(&self, pack: &mut PolicyPack) -> Result<(), CryptoError>;
    fn sign_grant(&self, grant: &mut Grant) -> Result<(), CryptoError>;
    fn sign_receipt(&self, receipt: &mut DecisionReceipt) -> Result<(), CryptoError>;
    fn sign_receipt_with_context(
        &self,
        receipt: &mut DecisionReceipt,
        ctx: &ReceiptReplayContext,
    ) -> Result<(), CryptoError>;
    fn sign_floor_table(&self, table: &mut CompiledFloorTable) -> Result<(), CryptoError>;
}

impl SigningKeypairExt for SigningKeypair {
    #[cfg(any(test, feature = "testkit"))]
    fn public_info(&self) -> TrustedKeyInfo {
        self.public_info_for(&KeyPurpose::general())
    }

    fn public_info_for(&self, purposes: &[KeyPurpose]) -> TrustedKeyInfo {
        TrustedKeyInfo::new(self.key_id(), self.public_key_b64(), purposes)
    }

    fn sign_pack(&self, pack: &mut PolicyPack) -> Result<(), CryptoError> {
        let payload = pack_signature_payload(pack)?;
        pack.key_id = Some(self.key_id().to_owned());
        pack.signature = Some(self.sign_bytes(DSSE_SIGNATURE_DOMAIN, &payload));
        Ok(())
    }

    fn sign_grant(&self, grant: &mut Grant) -> Result<(), CryptoError> {
        let payload = canonical_grant_bytes(grant)?;
        grant.key_id = Some(self.key_id().to_owned());
        grant.signature = Some(self.sign_bytes(DOMAIN_GRANT, &payload));
        Ok(())
    }

    fn sign_receipt(&self, receipt: &mut DecisionReceipt) -> Result<(), CryptoError> {
        self.sign_receipt_with_context(receipt, &ReceiptReplayContext::default())
    }

    fn sign_receipt_with_context(
        &self,
        receipt: &mut DecisionReceipt,
        ctx: &ReceiptReplayContext,
    ) -> Result<(), CryptoError> {
        let payload = canonical_receipt_payload(receipt, ctx)?;
        receipt.key_id = Some(self.key_id().to_owned());
        receipt.signature = Some(self.sign_bytes(DOMAIN_RECEIPT, &payload));
        receipt.signature_verified = Some(true);
        Ok(())
    }

    fn sign_floor_table(&self, table: &mut CompiledFloorTable) -> Result<(), CryptoError> {
        let payload = canonical_floor_bytes(table)?;
        table.key_id = Some(self.key_id().to_owned());
        table.signature = Some(self.sign_bytes(DOMAIN_FLOOR, &payload));
        Ok(())
    }
}

#[must_use]
pub fn verify_pack(pack: &PolicyPack, keys: &[TrustedKeyInfo]) -> SignatureStatus {
    verify_with_metadata(
        pack.key_id.as_deref(),
        pack.signature.as_deref(),
        keys,
        KeyPurpose::PolicyBundle,
        DSSE_SIGNATURE_DOMAIN,
        || pack_signature_payload(pack),
    )
}

/// Digest of the policy content covered by a pack signature.
pub fn pack_revision_digest(pack: &PolicyPack) -> Result<String, CryptoError> {
    Ok(domain_sha256_hex(
        DSSE_SIGNATURE_DOMAIN,
        &pack_signature_payload(pack)?,
    ))
}

#[must_use]
pub fn verify_grant(grant: &Grant, keys: &[TrustedKeyInfo]) -> SignatureStatus {
    verify_with_metadata(
        grant.key_id.as_deref(),
        grant.signature.as_deref(),
        keys,
        KeyPurpose::Grant,
        DOMAIN_GRANT,
        || canonical_grant_bytes(grant),
    )
}

#[must_use]
pub fn verify_receipt(receipt: &DecisionReceipt, keys: &[TrustedKeyInfo]) -> SignatureStatus {
    verify_receipt_with_context(receipt, &ReceiptReplayContext::default(), keys)
}

#[must_use]
pub fn verify_receipt_with_context(
    receipt: &DecisionReceipt,
    ctx: &ReceiptReplayContext,
    keys: &[TrustedKeyInfo],
) -> SignatureStatus {
    verify_with_metadata(
        receipt.key_id.as_deref(),
        receipt.signature.as_deref(),
        keys,
        KeyPurpose::Receipt,
        DOMAIN_RECEIPT,
        || canonical_receipt_payload(receipt, ctx),
    )
}

#[must_use]
pub fn verify_floor_table(table: &CompiledFloorTable, keys: &[TrustedKeyInfo]) -> SignatureStatus {
    verify_with_metadata(
        table.key_id.as_deref(),
        table.signature.as_deref(),
        keys,
        KeyPurpose::PolicyBundle,
        DOMAIN_FLOOR,
        || canonical_floor_bytes(table),
    )
}

fn verify_with_metadata<F>(
    key_id: Option<&str>,
    signature: Option<&str>,
    keys: &[TrustedKeyInfo],
    purpose: KeyPurpose,
    domain: &str,
    build_payload: F,
) -> SignatureStatus
where
    F: FnOnce() -> Result<Vec<u8>, CryptoError>,
{
    let (Some(kid), Some(sig)) = (key_id, signature) else {
        return SignatureStatus::Unsigned;
    };
    let Some(trusted) = keys.iter().find(|k| k.key_id == kid && k.allows(purpose)) else {
        return SignatureStatus::Invalid;
    };
    let Ok(payload) = build_payload() else {
        return SignatureStatus::Invalid;
    };
    match verify_bytes(&trusted.public_key_b64, domain, &payload, sig) {
        Ok(()) => SignatureStatus::Verified,
        Err(_) => SignatureStatus::Invalid,
    }
}

fn serialize_canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, CryptoError> {
    serde_json::to_vec(value).map_err(|e| CryptoError::Serialization(e.to_string()))
}

impl<'a> From<&'a PolicyRule> for CanonicalRule<'a> {
    fn from(rule: &'a PolicyRule) -> Self {
        Self {
            id: &rule.id,
            title: &rule.title,
            description: &rule.description,
            mode: rule.mode,
            min_grade: rule.min_grade,
            enabled: rule.enabled,
            locked: rule.locked,
            matcher: &rule.matcher,
            reason_template: &rule.reason_template,
            cedar: rule.cedar.as_deref(),
        }
    }
}

/// Compares the rule content carried by a pack signature.
#[must_use]
pub fn same_signed_rule_content(left: &PolicyRule, right: &PolicyRule) -> bool {
    CanonicalRule::from(left) == CanonicalRule::from(right)
}

fn pack_signature_payload(pack: &PolicyPack) -> Result<Vec<u8>, CryptoError> {
    canonical_pack_bytes(pack).map(|payload| dsse_pae(PACK_PAYLOAD_TYPE, &payload))
}

fn canonical_pack_bytes(pack: &PolicyPack) -> Result<Vec<u8>, CryptoError> {
    let rules = pack.rules.iter().map(CanonicalRule::from).collect();
    serialize_canonical(&CanonicalPack {
        id: &pack.id,
        name: &pack.name,
        description: &pack.description,
        version: &pack.version,
        channel: &pack.channel,
        rules,
        declared_reads: &pack.declared_reads,
    })
}

fn canonical_grant_bytes(grant: &Grant) -> Result<Vec<u8>, CryptoError> {
    serialize_canonical(&CanonicalGrant {
        grant_id: &grant.grant_id,
        rule_id: &grant.rule_id,
        session_id: &grant.session_id,
        device_id: &grant.device_id,
        action_class: grant.action_class,
        target_pattern: &grant.target_pattern,
        scope: grant.scope,
        grade: grant.grade,
        granted_at: grant.granted_at,
        expires_at: grant.expires_at,
        remaining_uses: grant.remaining_uses,
        note: &grant.note,
    })
}

pub fn canonical_receipt_payload(
    receipt: &DecisionReceipt,
    ctx: &ReceiptReplayContext,
) -> Result<Vec<u8>, CryptoError> {
    if ctx
        .provenance
        .as_deref()
        .is_some_and(|p| p.trim().is_empty())
    {
        return Err(CryptoError::Serialization(
            "receipt replay context provenance must not be empty".into(),
        ));
    }
    if ctx
        .bundle_digest
        .as_deref()
        .is_some_and(|d| d.trim().is_empty())
    {
        return Err(CryptoError::Serialization(
            "receipt replay context bundle_digest must not be empty".into(),
        ));
    }
    serialize_canonical(&CanonicalReceipt {
        receipt_id: &receipt.receipt_id,
        attempt_id: &receipt.attempt_id,
        session_id: &receipt.session_id,
        device_id: &receipt.device_id,
        agent_name: &receipt.agent_name,
        action_class: receipt.action_class,
        control_point: receipt.control_point,
        target: &receipt.target,
        verdict: receipt.verdict,
        would_be: receipt.would_be,
        rule_id: receipt.rule_id.as_deref(),
        pack_id: receipt.pack_id.as_deref(),
        mode_applied: receipt.mode_applied,
        grant_id: receipt.grant_id.as_deref(),
        reason: &receipt.reason,
        next_step: &receipt.next_step,
        response_action: receipt.response_action.as_ref(),
        receipt_digest: &receipt.receipt_digest,
        decided_at: receipt.decided_at,
        provenance: ctx.provenance.as_deref(),
        session_state_seq: ctx.session_state_seq,
        bundle_digest: ctx.bundle_digest.as_deref(),
        claimed_session_id: receipt.claimed_session_id.as_deref(),
        root_session_id: receipt.root_session_id.as_deref(),
    })
}

fn canonical_floor_bytes(table: &CompiledFloorTable) -> Result<Vec<u8>, CryptoError> {
    serialize_canonical(&CanonicalFloorTable {
        version: table.version,
        compiled_at: table.compiled_at,
        rules: &table.rules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::essentials_pack;

    #[test]
    fn ed25519_pack_signing_verifies_and_detects_tampering() {
        let kp = SigningKeypair::generate().unwrap();
        let keys = vec![kp.public_info()];

        let mut pack = essentials_pack();
        assert_eq!(verify_pack(&pack, &keys), SignatureStatus::Unsigned);

        kp.sign_pack(&mut pack).unwrap();
        assert_eq!(verify_pack(&pack, &keys), SignatureStatus::Verified);

        // Telemetry counter bumps must not invalidate the signed policy definition.
        pack.rules[0].hits = 42;
        assert_eq!(verify_pack(&pack, &keys), SignatureStatus::Verified);

        // Mutating rule mode must invalidate the signature.
        pack.rules[0].mode = Mode::Off;
        assert_eq!(verify_pack(&pack, &keys), SignatureStatus::Invalid);
    }

    fn sample_grant() -> Grant {
        Grant {
            grant_id: "g-1".into(),
            rule_id: "r-1".into(),
            session_id: "s-1".into(),
            device_id: "dev-1".into(),
            action_class: ActionClass::Exec,
            target_pattern: "git status".into(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G1,
            granted_at: Timestamp::from_second(1_700_000_000).unwrap(),
            expires_at: None,
            remaining_uses: Some(1),
            note: String::new(),
            key_id: None,
            signature: None,
        }
    }

    #[test]
    fn a_key_is_trusted_only_for_the_purposes_it_was_given() {
        let kp = SigningKeypair::generate().unwrap();
        let mut pack = essentials_pack();
        kp.sign_pack(&mut pack).unwrap();
        let mut grant = sample_grant();
        kp.sign_grant(&mut grant).unwrap();
        let mut floor = CompiledFloorTable {
            version: 1,
            compiled_at: Timestamp::from_second(1_700_000_000).unwrap(),
            rules: Vec::new(),
            key_id: None,
            signature: None,
        };
        kp.sign_floor_table(&mut floor).unwrap();

        let kernel_only = [kp.public_info_for(&[KeyPurpose::KernelObject])];
        assert_eq!(verify_pack(&pack, &kernel_only), SignatureStatus::Invalid);
        assert_eq!(verify_grant(&grant, &kernel_only), SignatureStatus::Invalid);
        assert_eq!(
            verify_floor_table(&floor, &kernel_only),
            SignatureStatus::Invalid
        );

        let grant_only = [kp.public_info_for(&[KeyPurpose::Grant])];
        assert_eq!(verify_grant(&grant, &grant_only), SignatureStatus::Verified);
        assert_eq!(verify_pack(&pack, &grant_only), SignatureStatus::Invalid);

        let none = [kp.public_info_for(&[])];
        assert_eq!(verify_pack(&pack, &none), SignatureStatus::Invalid);
        assert_eq!(verify_grant(&grant, &none), SignatureStatus::Invalid);

        let general = [kp.public_info()];
        assert_eq!(verify_pack(&pack, &general), SignatureStatus::Verified);
        assert_eq!(verify_grant(&grant, &general), SignatureStatus::Verified);
        assert_eq!(
            verify_floor_table(&floor, &general),
            SignatureStatus::Verified
        );
    }

    #[test]
    fn canonical_receipt_commits_provenance_session_seq_and_bundle_digest() {
        let kp = SigningKeypair::generate().unwrap();
        let keys = vec![kp.public_info()];
        let mut receipt = DecisionReceipt {
            receipt_id: "rcp_test_ctx".into(),
            attempt_id: "att-ctx".into(),
            session_id: "sess-ctx".into(),
            device_id: "dev-ctx".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "git status".into(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: Some("pack-essentials-slice0".into()),
            mode_applied: Some(Mode::Watch),
            grant_id: None,
            reason: "Allowed".into(),
            next_step: "None".into(),
            response_action: None,
            receipt_digest: "deadbeef".into(),
            decided_at: Timestamp::from_second(1_700_000_000).unwrap(),
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        };
        let ctx = ReceiptReplayContext {
            provenance: Some("hook-broker".into()),
            session_state_seq: Some(42),
            bundle_digest: Some("sha256:abcd".into()),
        };

        kp.sign_receipt_with_context(&mut receipt, &ctx).unwrap();
        assert_eq!(
            verify_receipt_with_context(&receipt, &ctx, &keys),
            SignatureStatus::Verified
        );
        assert_eq!(verify_receipt(&receipt, &keys), SignatureStatus::Invalid);

        let mut bad_prov = ctx.clone();
        bad_prov.provenance = Some("mcp-proxy".into());
        assert_eq!(
            verify_receipt_with_context(&receipt, &bad_prov, &keys),
            SignatureStatus::Invalid
        );

        let mut bad_seq = ctx.clone();
        bad_seq.session_state_seq = Some(43);
        assert_eq!(
            verify_receipt_with_context(&receipt, &bad_seq, &keys),
            SignatureStatus::Invalid
        );

        let mut bad_bundle = ctx;
        bad_bundle.bundle_digest = Some("sha256:ef01".into());
        assert_eq!(
            verify_receipt_with_context(&receipt, &bad_bundle, &keys),
            SignatureStatus::Invalid
        );
    }

    #[test]
    fn replay_context_rejects_empty_or_whitespace_metadata() {
        let kp = SigningKeypair::generate().unwrap();
        let mut receipt = DecisionReceipt {
            receipt_id: "rcp_empty_ctx".into(),
            attempt_id: "att-empty".into(),
            session_id: "sess-empty".into(),
            device_id: "dev-empty".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "git status".into(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: Some("pack-essentials-slice0".into()),
            mode_applied: Some(Mode::Watch),
            grant_id: None,
            reason: "Allowed".into(),
            next_step: "None".into(),
            response_action: None,
            receipt_digest: "deadbeef".into(),
            decided_at: Timestamp::from_second(1_700_000_000).unwrap(),
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        };

        for bad in ["", "   ", "\t\n"] {
            let err_prov = kp
                .sign_receipt_with_context(
                    &mut receipt,
                    &ReceiptReplayContext {
                        provenance: Some(bad.into()),
                        session_state_seq: Some(1),
                        bundle_digest: None,
                    },
                )
                .unwrap_err();
            assert_eq!(err_prov.code(), grdr_crypto::CODE_CRYPTO_SERIALIZATION);

            let err_bundle = kp
                .sign_receipt_with_context(
                    &mut receipt,
                    &ReceiptReplayContext {
                        provenance: Some("hook-broker".into()),
                        session_state_seq: Some(1),
                        bundle_digest: Some(bad.into()),
                    },
                )
                .unwrap_err();
            assert_eq!(err_bundle.code(), grdr_crypto::CODE_CRYPTO_SERIALIZATION);
        }
    }

    #[test]
    fn canonical_receipt_commits_response_action_against_tampering() {
        let kp = SigningKeypair::generate().unwrap();
        let keys = vec![kp.public_info()];
        let mut receipt = DecisionReceipt {
            receipt_id: "rcp_resp_test".into(),
            attempt_id: "att-resp".into(),
            session_id: "sess-resp".into(),
            device_id: "dev-resp".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Sensor,
            target: "bad.sh".into(),
            verdict: Verdict::Deny,
            would_be: None,
            rule_id: Some("sensor.block".into()),
            pack_id: Some("floor-or-engine".into()),
            mode_applied: Some(Mode::Block),
            grant_id: None,
            reason: "Blocked".into(),
            next_step: String::new(),
            response_action: Some(crate::policy::ReceiptResponseAction {
                action: "stop-job".into(),
                target: "job:sess-resp".into(),
                status: "applied".into(),
            }),
            receipt_digest: "deadbeef".into(),
            decided_at: Timestamp::from_second(1_700_000_000).unwrap(),
            key_id: None,
            signature: None,
            signature_verified: None,
        };
        kp.sign_receipt(&mut receipt).unwrap();
        assert_eq!(verify_receipt(&receipt, &keys), SignatureStatus::Verified);

        let mut tampered = receipt.clone();
        tampered.response_action = None;
        assert_eq!(verify_receipt(&tampered, &keys), SignatureStatus::Invalid);
    }
}
