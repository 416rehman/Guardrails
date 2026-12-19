// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Release catalogue and fleet-aware upgrade preflight (`D-58`, `D-59`, `D-71`).

use std::collections::BTreeMap;

use serde::Deserialize;

use super::SemVer;
use super::codes::CompatError;
use super::lifecycle::load_embedded_lifecycle_contract;
use super::preflight::{
    UpgradePreflightCheck, UpgradePreflightEvaluation, UpgradePreflightStatus,
    evaluate_upgrade_preflight_with_contracts,
};
use super::support::{SupportContract, load_embedded_support_contract};
use super::upgrade_path::{UpgradePathDocument, load_embedded_upgrade_path_doc};

const RELEASE_MANIFEST_SCHEMA: &str = "grdr.release-manifest.v1";
const COMPONENT_CATALOGUE: &str = "release-catalogue";
const COMPONENT_SCHEMA: &str = "schema";
const COMPONENT_WIRE: &str = "wire";
const COMPONENT_FLEET: &str = "daemon-fleet";

/// One release the server knows exists, read from its release manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRecord {
    pub version: SemVer,
    pub channel: String,
    pub released_at: String,
    pub avoid: bool,
    pub avoid_reason: Option<String>,
    pub wire_major: u32,
    pub schema_rev: u32,
}

/// The releases a server may upgrade to: mirror-synced or imported from an offline bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseCatalogue {
    releases: BTreeMap<SemVer, ReleaseRecord>,
}

#[derive(Deserialize)]
struct RawReleaseManifest {
    schema_version: String,
    bundle_version: String,
    #[serde(default)]
    channel: String,
    #[serde(default)]
    released_at: String,
    #[serde(default)]
    avoid: bool,
    #[serde(default)]
    avoid_reason: Option<String>,
    wire_major: u32,
    schema_rev: u32,
}

enum FleetVerdict {
    InWindow,
    TooOld { min: SemVer },
    TooNew { min_target: SemVer },
    Unreadable,
}

impl ReleaseCatalogue {
    pub fn insert(&mut self, record: ReleaseRecord) {
        self.releases.insert(record.version, record);
    }

    #[must_use]
    pub fn get(&self, version: SemVer) -> Option<&ReleaseRecord> {
        self.releases.get(&version)
    }
}

/// Parses one `grdr.release-manifest.v1` document into the record the catalogue keeps.
pub fn parse_release_manifest(raw: &str) -> Result<ReleaseRecord, CompatError> {
    let doc: RawReleaseManifest = serde_json::from_str(raw).map_err(|err| {
        CompatError::InvalidSupportContract(format!("invalid release manifest JSON: {err}"))
    })?;
    if doc.schema_version != RELEASE_MANIFEST_SCHEMA {
        return Err(CompatError::InvalidSupportContract(format!(
            "unsupported release manifest schema `{}` (expected `{RELEASE_MANIFEST_SCHEMA}`)",
            doc.schema_version
        )));
    }
    Ok(ReleaseRecord {
        version: SemVer::parse(&doc.bundle_version)?,
        channel: doc.channel,
        released_at: doc.released_at,
        avoid: doc.avoid,
        avoid_reason: doc.avoid_reason.filter(|reason| !reason.trim().is_empty()),
        wire_major: doc.wire_major,
        schema_rev: doc.schema_rev,
    })
}

/// Judges an upgrade from `from` to `target` against the embedded contracts, the catalogue and
/// the daemon versions the fleet's machines reported. A target outside the catalogue is refused.
pub fn evaluate_release_upgrade(
    catalogue: &ReleaseCatalogue,
    from: SemVer,
    target: SemVer,
    daemon_versions: &[&str],
    core_targets_healthy: bool,
) -> Result<UpgradePreflightEvaluation, CompatError> {
    let release = catalogue
        .get(target)
        .ok_or_else(|| CompatError::UnknownRelease(target.to_string()))?;
    let support = load_embedded_support_contract()?;
    let lifecycle = load_embedded_lifecycle_contract()?;
    let doc = load_embedded_upgrade_path_doc()?;
    let mut evaluation = evaluate_upgrade_preflight_with_contracts(
        &support,
        &lifecycle,
        &doc,
        Some(from),
        target,
        None,
        core_targets_healthy,
    )?;
    let mut rows = vec![
        catalogue_row(release, from),
        schema_row(&support, &doc, release, from),
        wire_row(&support, release, from),
    ];
    rows.extend(fleet_rows(&doc, target, from, daemon_versions));
    evaluation.overall_compatible &= rows
        .iter()
        .all(|row| row.status != UpgradePreflightStatus::Incompatible);
    evaluation.checks.extend(rows);
    Ok(evaluation)
}

fn row(
    component: &str,
    from: SemVer,
    target: SemVer,
    supported_range: String,
    status: UpgradePreflightStatus,
    warnings: Vec<String>,
    remediation: String,
) -> UpgradePreflightCheck {
    UpgradePreflightCheck {
        component: component.to_owned(),
        current_version: from,
        target_version: target,
        supported_range,
        status,
        error_code: None,
        agreed_capabilities: Vec::new(),
        warnings,
        remediation,
    }
}

fn catalogue_row(release: &ReleaseRecord, from: SemVer) -> UpgradePreflightCheck {
    let range = format!(
        "{} channel, released {}",
        release.channel, release.released_at
    );
    if release.avoid {
        let reason = release
            .avoid_reason
            .clone()
            .unwrap_or_else(|| "The vendor marked this release as one to avoid".to_owned());
        return row(
            COMPONENT_CATALOGUE,
            from,
            release.version,
            range,
            UpgradePreflightStatus::Incompatible,
            vec![reason],
            "Choose a newer release from the catalogue".to_owned(),
        );
    }
    row(
        COMPONENT_CATALOGUE,
        from,
        release.version,
        range,
        UpgradePreflightStatus::Compatible,
        Vec::new(),
        "Release is in the catalogue".to_owned(),
    )
}

fn schema_row(
    support: &SupportContract,
    doc: &UpgradePathDocument,
    release: &ReleaseRecord,
    from: SemVer,
) -> UpgradePreflightCheck {
    let running = support.compatibility_matrix.schema_rev;
    let range = format!("schema rev {running} -> {}", release.schema_rev);
    if release.schema_rev == running {
        return row(
            COMPONENT_SCHEMA,
            from,
            release.version,
            range,
            UpgradePreflightStatus::Compatible,
            Vec::new(),
            "No schema change".to_owned(),
        );
    }
    row(
        COMPONENT_SCHEMA,
        from,
        release.version,
        range,
        UpgradePreflightStatus::CompatibleWithWarnings,
        vec!["The upgrade changes the database schema".to_owned()],
        format!(
            "Back up first, then run `{}`",
            doc.guidance.migrate_preview_command
        ),
    )
}

fn wire_row(
    support: &SupportContract,
    release: &ReleaseRecord,
    from: SemVer,
) -> UpgradePreflightCheck {
    let running = support.compatibility_matrix.wire_major;
    let range = format!("wire v{running}");
    if release.wire_major == running {
        return row(
            COMPONENT_WIRE,
            from,
            release.version,
            range,
            UpgradePreflightStatus::Compatible,
            Vec::new(),
            "Wire protocol is unchanged".to_owned(),
        );
    }
    row(
        COMPONENT_WIRE,
        from,
        release.version,
        range,
        UpgradePreflightStatus::Incompatible,
        vec![format!(
            "The release speaks wire v{}, the fleet speaks v{running}",
            release.wire_major
        )],
        "Move through a release that supports both wire versions first".to_owned(),
    )
}

fn fleet_verdict(doc: &UpgradePathDocument, target: SemVer, raw: &str) -> FleetVerdict {
    let Ok(version) = SemVer::parse(raw) else {
        return FleetVerdict::Unreadable;
    };
    let behind = doc.sensor_skew.behind_minors;
    let ahead = doc.sensor_skew.ahead_minors;
    let min = SemVer::new(target.major, target.minor.saturating_sub(behind), 0);
    let max_minor = target.minor.saturating_add(ahead);
    if version.major == target.major && version.minor >= min.minor && version.minor <= max_minor {
        FleetVerdict::InWindow
    } else if version < min {
        FleetVerdict::TooOld { min }
    } else {
        FleetVerdict::TooNew {
            min_target: SemVer::new(version.major, version.minor.saturating_sub(ahead), 0),
        }
    }
}

fn fleet_rows(
    doc: &UpgradePathDocument,
    target: SemVer,
    from: SemVer,
    daemon_versions: &[&str],
) -> Vec<UpgradePreflightCheck> {
    let mut groups: BTreeMap<&str, usize> = BTreeMap::new();
    for raw in daemon_versions {
        let count = groups.entry(*raw).or_insert(0);
        *count = count.saturating_add(1);
    }
    let behind = doc.sensor_skew.behind_minors;
    let ahead = doc.sensor_skew.ahead_minors;
    let window = format!(
        "{}.{}.0 to {}.{}.x",
        target.major,
        target.minor.saturating_sub(behind),
        target.major,
        target.minor.saturating_add(ahead)
    );
    groups
        .into_iter()
        .map(|(raw, machines)| {
            let shown = SemVer::parse(raw).unwrap_or(from);
            let label = format!("{COMPONENT_FLEET} {raw}");
            let count = format!("{machines} machine(s) report daemon `{raw}`");
            match fleet_verdict(doc, target, raw) {
                FleetVerdict::InWindow => row(
                    &label,
                    shown,
                    target,
                    window.clone(),
                    UpgradePreflightStatus::Compatible,
                    vec![count],
                    "Inside the supported daemon window".to_owned(),
                ),
                FleetVerdict::TooOld { min } => row(
                    &label,
                    shown,
                    target,
                    window.clone(),
                    UpgradePreflightStatus::Incompatible,
                    vec![count],
                    format!("Upgrade these machines to {min} or later before moving the server to {target}"),
                ),
                FleetVerdict::TooNew { min_target } => row(
                    &label,
                    shown,
                    target,
                    window.clone(),
                    UpgradePreflightStatus::Incompatible,
                    vec![count],
                    format!("These machines are newer than {target} supports; choose a target of {min_target} or later"),
                ),
                FleetVerdict::Unreadable => row(
                    &label,
                    shown,
                    target,
                    window.clone(),
                    UpgradePreflightStatus::Incompatible,
                    vec![count],
                    "These machines reported a version the server cannot read; re-enrol or update them".to_owned(),
                ),
            }
        })
        .collect()
}
