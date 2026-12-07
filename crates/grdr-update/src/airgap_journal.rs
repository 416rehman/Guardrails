// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Sans-IO signed air-gap state journal tracking monotonic per-role and per-bundle-epoch
//! watermarks with TUF 5.3.11 root rotation recovery and SemVer epoch ordering.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::{SigningKeypair, constant_time_eq, verify_bytes};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::airgap_bundle_verify::AirgapBundleManifest;
use crate::tuf_rotation::roles_to_reset;
use crate::tuf_types::{
    FreshnessStatement, RootKeyRole, RootMetadata, SignedMetadata, SnapshotMetadata,
    TargetsMetadata, TimestampMetadata, TufRole, canonical_json, canonical_sha256, check_monotonic,
};

pub const AIRGAP_STATE_JOURNAL_DOMAIN: &str = "grdr.airgap.state-journal.v1";

pub struct AirgapTufChain<'a> {
    pub timestamp: &'a SignedMetadata<TimestampMetadata>,
    pub snapshot: &'a SignedMetadata<SnapshotMetadata>,
    pub targets: &'a SignedMetadata<TargetsMetadata>,
    pub binaries: Option<&'a SignedMetadata<TargetsMetadata>>,
    pub freshness: Option<&'a SignedMetadata<FreshnessStatement>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapBundleEpoch {
    pub bundle_version: String,
    pub created_at: Timestamp,
    pub timestamp_version: u64,
    pub snapshot_version: u64,
    pub targets_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binaries_version: Option<u64>,
    pub manifest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_floor: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapStateJournal {
    pub root_version: u64,
    pub root_fingerprint: String,
    /// Fingerprint of the root the site first anchored to; later rotations chain from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_root_fingerprint: Option<String>,
    #[serde(default)]
    pub root_roles: BTreeMap<TufRole, RootKeyRole>,
    pub role_versions: BTreeMap<TufRole, u64>,
    pub bundle_epochs: BTreeMap<String, AirgapBundleEpoch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAirgapStateJournal {
    pub journal: AirgapStateJournal,
    pub key_id: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrereleaseIdent {
    Numeric(u64),
    AlphaNum(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleSemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PrereleaseIdent>,
}

impl Ord for PrereleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNum(_)) => Ordering::Less,
            (Self::AlphaNum(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNum(a), Self::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BundleSemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for BundleSemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl BundleSemVer {
    #[must_use]
    pub fn encode_u64(&self) -> u64 {
        self.major
            .saturating_mul(1_000_000)
            .saturating_add(self.minor.saturating_mul(1_000))
            .saturating_add(self.patch)
    }
}

pub fn parse_bundle_semver(raw: &str) -> Result<BundleSemVer, UpdateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        return Err(UpdateError::MalformedMetadata(format!(
            "unsafe or malformed bundle version `{raw}`"
        )));
    }
    let no_build = match trimmed.split_once('+') {
        Some((before, build)) => {
            if build.contains('+') || build.split('.').any(str::is_empty) {
                return Err(UpdateError::MalformedMetadata(format!(
                    "malformed build metadata in `{raw}`"
                )));
            }
            before
        }
        None => trimmed,
    };
    let (core, prerelease) = match no_build.split_once('-') {
        Some((c, pre)) => (c, parse_prerelease(pre, raw)?),
        None => (no_build, Vec::new()),
    };
    let mut parts = core.split('.');
    let major = parse_ver_part(parts.next(), raw)?;
    let minor = parse_ver_part(parts.next(), raw)?;
    let patch = parse_ver_part(parts.next(), raw)?;
    if parts.next().is_some() {
        return Err(UpdateError::MalformedMetadata(format!(
            "invalid semver triple `{raw}`"
        )));
    }
    Ok(BundleSemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn parse_prerelease(pre: &str, full: &str) -> Result<Vec<PrereleaseIdent>, UpdateError> {
    if pre.is_empty() {
        return Err(UpdateError::MalformedMetadata(format!(
            "empty prerelease tag in `{full}`"
        )));
    }
    let mut out = Vec::new();
    for seg in pre.split('.') {
        if seg.is_empty() {
            return Err(UpdateError::MalformedMetadata(format!(
                "empty prerelease identifier in `{full}`"
            )));
        }
        if seg.bytes().all(|b| b.is_ascii_digit()) {
            if has_leading_zero(seg) {
                return Err(UpdateError::MalformedMetadata(format!(
                    "leading zero in prerelease identifier in `{full}`"
                )));
            }
            let num = seg.parse::<u64>().map_err(|_| {
                UpdateError::MalformedMetadata(format!("prerelease overflow in `{full}`"))
            })?;
            out.push(PrereleaseIdent::Numeric(num));
        } else {
            out.push(PrereleaseIdent::AlphaNum(seg.to_owned()));
        }
    }
    Ok(out)
}

fn parse_ver_part(part: Option<&str>, full: &str) -> Result<u64, UpdateError> {
    let seg =
        part.ok_or_else(|| UpdateError::MalformedMetadata(format!("invalid semver `{full}`")))?;
    if seg.is_empty() || has_leading_zero(seg) || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdateError::MalformedMetadata(format!(
            "invalid numeric semver component in `{full}`"
        )));
    }
    seg.parse::<u64>()
        .map_err(|_| UpdateError::MalformedMetadata(format!("semver overflow in `{full}`")))
}

fn has_leading_zero(value: &str) -> bool {
    value.len() > 1 && value.starts_with('0')
}

pub fn root_fingerprint(root: &RootMetadata) -> Result<String, UpdateError> {
    Ok(format!("fp_{}", canonical_sha256(&canonical_json(root)?)))
}

impl AirgapStateJournal {
    pub fn seal(&self, signer: &SigningKeypair) -> Result<SignedAirgapStateJournal, UpdateError> {
        let raw = canonical_json(self)?;
        let signature_b64 = signer.sign_bytes(AIRGAP_STATE_JOURNAL_DOMAIN, &raw);
        Ok(SignedAirgapStateJournal {
            journal: self.clone(),
            key_id: signer.key_id().to_owned(),
            signature_b64,
        })
    }

    pub fn open_verified(
        signed: &SignedAirgapStateJournal,
        signer_key_id: &str,
        public_key_b64: &str,
    ) -> Result<Self, UpdateError> {
        if signed.key_id != signer_key_id {
            return Err(UpdateError::InvalidSignature(
                "air-gap state journal signer key_id mismatch".into(),
            ));
        }
        let raw = canonical_json(&signed.journal)?;
        verify_bytes(
            public_key_b64,
            AIRGAP_STATE_JOURNAL_DOMAIN,
            &raw,
            &signed.signature_b64,
        )
        .map_err(|_| {
            UpdateError::InvalidSignature(
                "air-gap state journal signature verification failed".into(),
            )
        })?;
        Ok(signed.journal.clone())
    }

    pub(crate) fn check_transition(
        &self,
        root: &RootMetadata,
        root_fp: &str,
        chain: &AirgapTufChain<'_>,
        manifest: &AirgapBundleManifest,
        manifest_sha256: &str,
    ) -> Result<BTreeSet<TufRole>, UpdateError> {
        let candidate_ver = parse_bundle_semver(&manifest.bundle_version)?;
        let mut reset = BTreeSet::new();

        if self.root_version > 0 {
            if root.version < self.root_version {
                return Err(UpdateError::RollbackDetected {
                    role: "project::root".into(),
                    found: root.version,
                    trusted: self.root_version,
                });
            }
            if root.version == self.root_version
                && !self.root_fingerprint.is_empty()
                && !constant_time_eq(self.root_fingerprint.as_bytes(), root_fp.as_bytes())
            {
                return Err(UpdateError::UnauthorizedRoot(
                    "project root fingerprint conflicts with persisted air-gap journal".into(),
                ));
            }
            if root.version > self.root_version {
                reset = roles_to_reset(&self.root_roles, &root.roles);
            }
            for (role, label, found) in [
                (
                    TufRole::Timestamp,
                    "airgap::project::timestamp",
                    chain.timestamp.signed.version,
                ),
                (
                    TufRole::Snapshot,
                    "airgap::project::snapshot",
                    chain.snapshot.signed.version,
                ),
                (
                    TufRole::Targets,
                    "airgap::project::targets",
                    chain.targets.signed.version,
                ),
            ] {
                if !reset.contains(&role)
                    && let Some(&prev) = self.role_versions.get(&role)
                {
                    check_monotonic(label, found, prev)?;
                }
            }
            if let Some(bin_meta) = chain.binaries
                && !reset.contains(&TufRole::Binaries)
                && let Some(&prev) = self.role_versions.get(&TufRole::Binaries)
            {
                check_monotonic("airgap::project::binaries", bin_meta.signed.version, prev)?;
            }
        }

        if let Some(prev) = self.bundle_epochs.get(&manifest.bundle_id) {
            if let Some(ref floor_str) = prev.security_floor {
                let floor_ver = parse_bundle_semver(floor_str)?;
                if candidate_ver < floor_ver {
                    return Err(UpdateError::SecurityFloorViolation {
                        found: candidate_ver.encode_u64(),
                        floor: floor_ver.encode_u64(),
                    });
                }
            }
            let prev_ver = parse_bundle_semver(&prev.bundle_version)?;
            if candidate_ver < prev_ver {
                return Err(UpdateError::RollbackDetected {
                    role: format!("airgap::{}::bundle_version", manifest.bundle_id),
                    found: candidate_ver.encode_u64(),
                    trusted: prev_ver.encode_u64(),
                });
            }
            if manifest.created_at < prev.created_at {
                return Err(UpdateError::RollbackDetected {
                    role: format!("airgap::{}::created_at", manifest.bundle_id),
                    found: u64::try_from(manifest.created_at.as_second().max(0)).unwrap_or(0),
                    trusted: u64::try_from(prev.created_at.as_second().max(0)).unwrap_or(0),
                });
            }
            for (role, label, found, prev_epoch) in [
                (
                    TufRole::Timestamp,
                    "timestamp",
                    chain.timestamp.signed.version,
                    prev.timestamp_version,
                ),
                (
                    TufRole::Snapshot,
                    "snapshot",
                    chain.snapshot.signed.version,
                    prev.snapshot_version,
                ),
                (
                    TufRole::Targets,
                    "targets",
                    chain.targets.signed.version,
                    prev.targets_version,
                ),
            ] {
                if !reset.contains(&role) {
                    check_monotonic(
                        &format!("airgap::{}::{label}", manifest.bundle_id),
                        found,
                        prev_epoch,
                    )?;
                }
            }
            if let (Some(bin_meta), Some(prev_bin)) = (chain.binaries, prev.binaries_version)
                && !reset.contains(&TufRole::Binaries)
            {
                check_monotonic(
                    &format!("airgap::{}::binaries", manifest.bundle_id),
                    bin_meta.signed.version,
                    prev_bin,
                )?;
            }
            if !constant_time_eq(manifest_sha256.as_bytes(), prev.manifest_sha256.as_bytes()) {
                let same_tuf = (!reset.contains(&TufRole::Timestamp)
                    && chain.timestamp.signed.version == prev.timestamp_version)
                    || (!reset.contains(&TufRole::Snapshot)
                        && chain.snapshot.signed.version == prev.snapshot_version)
                    || (!reset.contains(&TufRole::Targets)
                        && chain.targets.signed.version == prev.targets_version);
                if candidate_ver == prev_ver || manifest.created_at == prev.created_at || same_tuf {
                    return Err(UpdateError::MixAndMatchDetected(format!(
                        "airgap::{} reuses bundle version, epoch timestamp, or TUF version with a different manifest digest",
                        manifest.bundle_id
                    )));
                }
            }
        }
        Ok(reset)
    }

    pub(crate) fn record_transition(
        &mut self,
        root: &RootMetadata,
        root_fp: String,
        chain: &AirgapTufChain<'_>,
        manifest: &AirgapBundleManifest,
        manifest_sha256: String,
        reset: &BTreeSet<TufRole>,
    ) {
        if !reset.is_empty() {
            self.role_versions.retain(|r, _| !reset.contains(r));
            for epoch in self.bundle_epochs.values_mut() {
                if reset.contains(&TufRole::Timestamp) {
                    epoch.timestamp_version = 0;
                }
                if reset.contains(&TufRole::Snapshot) {
                    epoch.snapshot_version = 0;
                }
                if reset.contains(&TufRole::Targets) {
                    epoch.targets_version = 0;
                }
                if reset.contains(&TufRole::Binaries) {
                    epoch.binaries_version = None;
                }
            }
        }
        for (role, ver) in [
            (TufRole::Timestamp, chain.timestamp.signed.version),
            (TufRole::Snapshot, chain.snapshot.signed.version),
            (TufRole::Targets, chain.targets.signed.version),
        ] {
            let next = if reset.contains(&role) {
                ver
            } else {
                self.role_versions.get(&role).copied().unwrap_or(0).max(ver)
            };
            self.role_versions.insert(role, next);
        }
        if let Some(bin_meta) = chain.binaries {
            let next = if reset.contains(&TufRole::Binaries) {
                bin_meta.signed.version
            } else {
                self.role_versions
                    .get(&TufRole::Binaries)
                    .copied()
                    .unwrap_or(0)
                    .max(bin_meta.signed.version)
            };
            self.role_versions.insert(TufRole::Binaries, next);
        }
        let existing_floor = self
            .bundle_epochs
            .get(&manifest.bundle_id)
            .and_then(|e| e.security_floor.clone());
        self.root_version = root.version;
        self.root_fingerprint = root_fp;
        self.root_roles = root.roles.clone();
        self.bundle_epochs.insert(
            manifest.bundle_id.clone(),
            AirgapBundleEpoch {
                bundle_version: manifest.bundle_version.clone(),
                created_at: manifest.created_at,
                timestamp_version: chain.timestamp.signed.version,
                snapshot_version: chain.snapshot.signed.version,
                targets_version: chain.targets.signed.version,
                binaries_version: chain.binaries.map(|b| b.signed.version),
                manifest_sha256,
                security_floor: existing_floor,
            },
        );
    }
}
