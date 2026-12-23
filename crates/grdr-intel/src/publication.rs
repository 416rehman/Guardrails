// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Which mirrored intel may leave the server that holds it (`docs/design/14` Q1, Q2, Q5, Q6).

use serde::{Deserialize, Serialize};

use crate::IntelError;
use crate::record::{IntelRecord, ObservableKind, normalize_org_token};

/// What [`normalize_org_token`] returns for an organisation that is Guardrails itself.
pub(crate) const SELF_ORG_TOKEN: &str = "__self__";

const PURL_PREFIX: &str = "pkg:";

/// Where a feed's records may go, declared per feed (`Q2`, `Q6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Redistribution {
    /// Delivered to this deployment's devices and included in exports.
    Public,
    /// Delivered to this deployment's devices only; never in an export.
    ServerLocalOnly,
    /// Kept as a reference to the upstream verdict; never delivered or exported as a verdict.
    ReferenceOnly,
}

/// Operator choices that gate publication of records (`Q1`, `Q5`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PublicationPolicy {
    /// Whether records Guardrails produced itself may be exported.
    pub first_party_enabled: bool,
    /// Package-URL types of ecosystems no upstream accepts yet, such as `grdr`.
    pub provisional_purl_prefixes: Vec<String>,
}

/// Exported records split by whether the upstream ecosystem database accepts them (`Q1`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EcosystemPartition {
    pub standard: Vec<IntelRecord>,
    pub provisional: Vec<IntelRecord>,
}

impl Redistribution {
    /// Whether records of this class become verdicts on this deployment's devices.
    #[must_use]
    pub const fn reaches_devices(self) -> bool {
        !matches!(self, Self::ReferenceOnly)
    }

    /// Whether records of this class may leave the server in an export.
    #[must_use]
    pub const fn leaves_server(self) -> bool {
        matches!(self, Self::Public)
    }
}

impl PublicationPolicy {
    fn is_provisional(&self, record: &IntelRecord) -> bool {
        record
            .observables
            .iter()
            .filter(|obs| obs.kind == ObservableKind::PackagePurl)
            .filter_map(|obs| purl_type(&obs.value))
            .any(|purl_type| {
                self.provisional_purl_prefixes
                    .iter()
                    .any(|prefix| purl_type.starts_with(prefix.as_str()))
            })
    }
}

/// True when any evidence on `record` was written by Guardrails itself.
#[must_use]
pub fn is_first_party_record(record: &IntelRecord) -> bool {
    record
        .evidence
        .iter()
        .any(|ev| normalize_org_token(&ev.organisation) == SELF_ORG_TOKEN)
}

/// The records of a feed of class `redistribution` that an export may carry.
///
/// Fails closed when a first-party record would be published without the operator enabling it.
pub fn exportable_records(
    redistribution: Redistribution,
    records: &[IntelRecord],
    policy: &PublicationPolicy,
) -> Result<Vec<IntelRecord>, IntelError> {
    if !redistribution.leaves_server() {
        return Ok(Vec::new());
    }
    if !policy.first_party_enabled && records.iter().any(is_first_party_record) {
        return Err(IntelError::PublicationRefused(
            "first-party records are not enabled for publication".into(),
        ));
    }
    Ok(records.to_vec())
}

/// Splits `records` into those whose package ecosystems upstream accepts and those that stay on
/// Guardrails' own feed.
#[must_use]
pub fn partition_by_ecosystem(
    records: Vec<IntelRecord>,
    policy: &PublicationPolicy,
) -> EcosystemPartition {
    let (provisional, standard) = records
        .into_iter()
        .partition(|record| policy.is_provisional(record));
    EcosystemPartition {
        standard,
        provisional,
    }
}

fn purl_type(purl: &str) -> Option<String> {
    let rest = purl.trim().strip_prefix(PURL_PREFIX)?;
    let (purl_type, _) = rest.split_once('/')?;
    Some(purl_type.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{
        ClaimDisposition, ClaimNature, EvidenceFeed, GrdrIntelId, IntelEvidence, IntelObservable,
        IntelSeverity, MethodFamily, ReviewState,
    };

    fn record(seq: u32, purl: &str, organisation: &str) -> IntelRecord {
        IntelRecord {
            id: GrdrIntelId::parse(&format!("GRDRI-2026-{seq:05}")).unwrap(),
            title: "test record".into(),
            severity: IntelSeverity::High,
            withdrawn: false,
            observables: vec![IntelObservable {
                kind: ObservableKind::PackagePurl,
                value: purl.into(),
                version_range: None,
            }],
            evidence: vec![IntelEvidence {
                feed: EvidenceFeed::Ossf,
                organisation: organisation.into(),
                method_family: MethodFamily::HumanReview,
                nature: ClaimNature::Malicious,
                review_state: ReviewState::PublishedExternalHumanReview,
                disposition: ClaimDisposition::Active,
                reference_url: None,
                based_on_organisation: None,
                summary: "test".into(),
            }],
            timestamp: None,
            valid_until: None,
            tlp: None,
            withdrawal_tombstone: None,
        }
    }

    fn policy(first_party_enabled: bool) -> PublicationPolicy {
        PublicationPolicy {
            first_party_enabled,
            provisional_purl_prefixes: vec!["grdr".into()],
        }
    }

    #[test]
    fn only_public_feeds_leave_the_server() {
        let records = vec![record(1, "pkg:npm/left-pad", "OpenSSF")];
        let exported = |class| exportable_records(class, &records, &policy(false)).unwrap();
        assert_eq!(exported(Redistribution::Public), records);
        assert!(exported(Redistribution::ServerLocalOnly).is_empty());
        assert!(exported(Redistribution::ReferenceOnly).is_empty());
    }

    #[test]
    fn reference_only_feeds_never_become_device_verdicts() {
        assert!(Redistribution::Public.reaches_devices());
        assert!(Redistribution::ServerLocalOnly.reaches_devices());
        assert!(!Redistribution::ReferenceOnly.reaches_devices());
    }

    #[test]
    fn first_party_records_are_refused_until_the_operator_enables_them() {
        let records = vec![record(1, "pkg:npm/left-pad", "Guardrails Research")];
        assert!(is_first_party_record(&records[0]));
        let refused = exportable_records(Redistribution::Public, &records, &policy(false));
        assert!(matches!(refused, Err(IntelError::PublicationRefused(_))));
        let allowed = exportable_records(Redistribution::Public, &records, &policy(true)).unwrap();
        assert_eq!(allowed, records);
    }

    #[test]
    fn third_party_records_need_no_publication_switch() {
        let records = vec![record(1, "pkg:npm/left-pad", "OpenSSF")];
        assert!(!is_first_party_record(&records[0]));
        assert!(exportable_records(Redistribution::Public, &records, &policy(false)).is_ok());
    }

    #[test]
    fn provisional_ecosystems_are_separated_from_standard_ones() {
        let records = vec![
            record(1, "pkg:npm/left-pad", "OpenSSF"),
            record(2, "pkg:pypi/requests", "OpenSSF"),
            record(3, "pkg:grdr-skill/evil-skill", "OpenSSF"),
        ];
        let split = partition_by_ecosystem(records, &policy(false));
        assert_eq!(split.standard.len(), 2);
        assert_eq!(split.provisional.len(), 1);
        assert_eq!(split.provisional[0].id.as_str(), "GRDRI-2026-00003");
    }

    #[test]
    fn an_empty_prefix_list_keeps_every_record_standard() {
        let records = vec![record(1, "pkg:grdr-skill/evil-skill", "OpenSSF")];
        let split = partition_by_ecosystem(records, &PublicationPolicy::default());
        assert_eq!(split.standard.len(), 1);
        assert!(split.provisional.is_empty());
    }
}
