// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Distribution manifest (`dist.toml`) parser and server profile adapter closure resolver (`D-34`, `E2`, `GRDR-CFG-0007`).

use std::collections::BTreeMap;

use grdr_model::CodedError;
use serde::{Deserialize, Serialize};

use crate::dist_parse::parse_dist_manifest_toml;
use crate::dist_toml::parse_support_bus_map_strict;
pub use crate::dist_trust::{
    is_valid_apple_team_id, is_valid_macos_signing_id_prefix, is_valid_sha256_lower_hex,
    matches_macos_signing_id_prefix,
};
use crate::tenant::ProfileKind;

pub const CODE_CFG_PROFILE_CLOSURE: &str = "GRDR-CFG-0007";
pub const EMBEDDED_DIST_TOML: &str = include_str!("../../../deploy/release/dist.toml");
pub const EMBEDDED_SUPPORT_TOML: &str = include_str!("../../../contracts/support.toml");
const EXPECTED_DIST_SCHEMA: &str = "grdr.dist.v1alpha1";

/// Update source declaration from `[[updates.sources]]` in `dist.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistUpdateSource {
    pub id: String,
    pub role: String,
    pub uri: String,
    pub priority: u32,
    pub immutable_cache: bool,
    /// How a release target maps to a path under `uri` when the source's file names are flat, as
    /// GitHub Release assets are; see [`crate::dist_target::TargetFile`] for the tokens.
    pub target_template: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistManifest {
    pub schema: String,
    pub brand_manifest: String,
    pub channel_default: String,
    pub phone_home: bool,
    pub release_manifest_schema: String,
    pub compatibility_matrix: String,
    pub tier1_adapters: Vec<String>,
    pub contrib_adapters: Vec<String>,
    pub trust: DistTrust,
    pub signing: DistSigning,
    #[serde(default)]
    pub update_sources: Vec<DistUpdateSource>,
}

/// Native platform binary signature trust configuration from `[trust]` in `dist.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistTrust {
    pub require_platform_signature: bool,
    pub windows_authenticode_thumbprints: Vec<String>,
    pub windows_authenticode_subjects: Vec<String>,
    pub macos_team_id: String,
    pub macos_signing_id_prefix: String,
    pub linux_pgp_keyring_path: String,
}

/// Release signing identity, SLSA builder and DSSE payload types pinned in `[signing]` in `dist.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistSigning {
    pub oidc_issuer: String,
    pub repository: String,
    pub workflow_path: String,
    pub source_ref: String,
    /// `runDetails.builder.id` the release's SLSA v1 provenance must name.
    pub slsa_builder_id: String,
    /// `buildDefinition.buildType` the release's SLSA v1 provenance must name.
    pub slsa_build_type: String,
    pub dsse_payload_type: String,
    pub pack_manifest_payload_type: String,
    pub binary_manifest_payload_type: String,
    pub airgap_manifest_payload_type: String,
    pub tuf_target_payload_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileAdapterRule {
    pub relational: Vec<String>,
    pub bus: Vec<String>,
    pub events: Vec<String>,
    pub blobs: Vec<String>,
    pub keys: Vec<String>,
    pub max_orgs: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileClosureRequest {
    pub profile: ProfileKind,
    pub relational_adapter: String,
    pub bus_adapter: String,
    pub events_adapter: String,
    pub blob_adapter: String,
    pub keys_adapter: String,
    pub organisation_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedProfileClosure {
    pub profile: ProfileKind,
    pub relational_adapter: String,
    pub bus_adapter: String,
    pub events_adapter: String,
    pub blob_adapter: String,
    pub keys_adapter: String,
    pub admitted_adapters: Vec<String>,
}

impl DistTrust {
    /// Returns `true` when any platform publisher pin or keyring path is configured in `[trust]`.
    #[must_use]
    pub fn has_any_platform_pin(&self) -> bool {
        !self.windows_authenticode_thumbprints.is_empty()
            || !self.windows_authenticode_subjects.is_empty()
            || !self.macos_team_id.is_empty()
            || !self.linux_pgp_keyring_path.is_empty()
    }
}

impl DistSigning {
    /// Expected DSSE `payloadType` values for a TUF target, keyed by whether the target is a binary.
    #[must_use]
    pub fn expected_dsse_payload_types(&self, is_binary: bool) -> Vec<&str> {
        if is_binary {
            vec![
                self.binary_manifest_payload_type.as_str(),
                self.airgap_manifest_payload_type.as_str(),
                self.tuf_target_payload_type.as_str(),
            ]
        } else {
            vec![
                self.pack_manifest_payload_type.as_str(),
                self.dsse_payload_type.as_str(),
                self.airgap_manifest_payload_type.as_str(),
                self.tuf_target_payload_type.as_str(),
            ]
        }
    }
}

pub fn load_embedded_dist_manifest() -> Result<DistManifest, CodedError> {
    parse_dist_toml(EMBEDDED_DIST_TOML)
}

pub fn parse_dist_toml(raw: &str) -> Result<DistManifest, CodedError> {
    let manifest = parse_dist_manifest_toml(raw)?;
    if manifest.schema != EXPECTED_DIST_SCHEMA {
        return Err(cfg_err(format!(
            "unsupported dist.toml schema `{}` (expected `{EXPECTED_DIST_SCHEMA}`)",
            manifest.schema
        )));
    }
    if manifest.phone_home {
        return Err(cfg_err(
            "dist.toml violates P16 invariant: phone_home must remain false",
        ));
    }
    if manifest.tier1_adapters.is_empty() {
        return Err(cfg_err("dist.toml [adapters].tier1 cannot be empty"));
    }
    Ok(manifest)
}

pub fn resolve_profile_closure(
    manifest: &DistManifest,
    req_cfg: &ProfileClosureRequest,
) -> Result<ResolvedProfileClosure, CodedError> {
    resolve_profile_closure_with_support(manifest, req_cfg, EMBEDDED_SUPPORT_TOML)
}

pub fn resolve_profile_closure_with_support(
    manifest: &DistManifest,
    req_cfg: &ProfileClosureRequest,
    support_toml: &str,
) -> Result<ResolvedProfileClosure, CodedError> {
    let support_bus = parse_support_bus_map_strict(support_toml)?;
    let profile_name = profile_label(req_cfg.profile);
    if req_cfg.organisation_count == 0 {
        return Err(cfg_err(format!(
            "profile `{profile_name}` requires organisation_count >= 1"
        )));
    }
    let rule = profile_rule(req_cfg.profile, manifest, &support_bus)?;

    if let Some(max_orgs) = rule.max_orgs
        && req_cfg.organisation_count > max_orgs
    {
        return Err(cfg_err(format!(
            "profile `{profile_name}` supports at most {max_orgs} organisation(s), got {}",
            req_cfg.organisation_count
        )));
    }

    let selected = [
        (
            "relational",
            req_cfg.relational_adapter.as_str(),
            &rule.relational,
        ),
        ("bus", req_cfg.bus_adapter.as_str(), &rule.bus),
        ("events", req_cfg.events_adapter.as_str(), &rule.events),
        ("blob", req_cfg.blob_adapter.as_str(), &rule.blobs),
        ("keys", req_cfg.keys_adapter.as_str(), &rule.keys),
    ];

    let mut admitted = Vec::with_capacity(selected.len());
    for (slot_name, adapter_name, allowed_for_slot) in selected {
        let trimmed = adapter_name.trim();
        if trimmed.is_empty() || is_forbidden_test_adapter(trimmed) {
            return Err(cfg_err(format!(
                "{slot_name} adapter `{adapter_name}` is forbidden in production profile `{profile_name}`"
            )));
        }
        if !allowed_for_slot.iter().any(|a| a == trimmed) {
            return Err(cfg_err(format!(
                "{slot_name} adapter `{trimmed}` is not part of profile `{profile_name}`"
            )));
        }
        if slot_requires_dist_admission(slot_name)
            && !manifest.tier1_adapters.iter().any(|a| a == trimmed)
            && !manifest.contrib_adapters.iter().any(|a| a == trimmed)
        {
            return Err(cfg_err(format!(
                "{slot_name} adapter `{trimmed}` is not admitted in dist.toml"
            )));
        }
        if !admitted.iter().any(|a| a == trimmed) {
            admitted.push(trimmed.to_owned());
        }
    }

    Ok(ResolvedProfileClosure {
        profile: req_cfg.profile,
        relational_adapter: req_cfg.relational_adapter.trim().to_owned(),
        bus_adapter: req_cfg.bus_adapter.trim().to_owned(),
        events_adapter: req_cfg.events_adapter.trim().to_owned(),
        blob_adapter: req_cfg.blob_adapter.trim().to_owned(),
        keys_adapter: req_cfg.keys_adapter.trim().to_owned(),
        admitted_adapters: admitted,
    })
}

fn slot_requires_dist_admission(slot_name: &str) -> bool {
    matches!(slot_name, "relational" | "bus" | "events" | "blob" | "keys")
}

fn is_forbidden_test_adapter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("memory") || lower.contains("testkit") || lower.contains("kitkey")
}

fn profile_label(profile: ProfileKind) -> &'static str {
    match profile {
        ProfileKind::Embedded => "embedded",
        ProfileKind::Ha => "ha",
        ProfileKind::Distributed => "distributed",
    }
}

fn admit_exact(manifest: &DistManifest, allow: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for src in manifest
        .tier1_adapters
        .iter()
        .chain(manifest.contrib_adapters.iter())
    {
        if allow.contains(&src.as_str()) && !out.iter().any(|x| x == src) {
            out.push(src.clone());
        }
    }
    out
}

fn bus_allowlist_for_profile(
    profile: ProfileKind,
    support_bus: &BTreeMap<String, String>,
) -> Result<&'static [&'static str], CodedError> {
    let label = profile_label(profile);
    let Some(bus_token) = support_bus.get(label).map(String::as_str) else {
        return Err(cfg_err(format!(
            "support.toml [platform.bus] missing `{label}` mapping"
        )));
    };
    match profile {
        ProfileKind::Embedded if bus_token == "sqlite-log" => Ok(&["grdr-bus-log"]),
        ProfileKind::Ha if bus_token == "postgresql-log" => Ok(&["grdr-bus-log"]),
        ProfileKind::Distributed if bus_token.starts_with("nats-jetstream") => {
            Ok(&["grdr-bus-nats"])
        }
        _ => Err(cfg_err(format!(
            "support.toml [platform.bus].{label} = `{bus_token}` is unsupported"
        ))),
    }
}

fn profile_rule(
    profile: ProfileKind,
    manifest: &DistManifest,
    support_bus: &BTreeMap<String, String>,
) -> Result<ProfileAdapterRule, CodedError> {
    let bus_allow = bus_allowlist_for_profile(profile, support_bus)?;
    let rule = match profile {
        ProfileKind::Embedded => ProfileAdapterRule {
            relational: admit_exact(manifest, &["grdr-rel-sqlite"]),
            bus: admit_exact(manifest, bus_allow),
            events: admit_exact(manifest, &["grdr-lake"]),
            blobs: admit_exact(manifest, &["grdr-store-local", "grdr-blob"]),
            keys: admit_exact(manifest, &["local", "kms"]),
            max_orgs: Some(1),
        },
        ProfileKind::Ha | ProfileKind::Distributed => ProfileAdapterRule {
            relational: admit_exact(manifest, &["grdr-rel-postgres"]),
            bus: admit_exact(manifest, bus_allow),
            events: admit_exact(manifest, &["grdr-lake"]),
            blobs: admit_exact(manifest, &["grdr-blob"]),
            keys: admit_exact(manifest, &["local", "kms"]),
            max_orgs: None,
        },
    };
    Ok(rule)
}

pub(crate) fn cfg_err(detail: impl Into<String>) -> CodedError {
    CodedError::new(
        CODE_CFG_PROFILE_CLOSURE,
        detail.into(),
        "Select adapters belonging to the chosen server profile (`embedded`, `ha`, `distributed`) in dist.toml.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_dist_toml() -> String {
        format!(
            "{EMBEDDED_DIST_TOML}\ncontrib = [\"grdr-blob\", \"kms\", \"evil-grdr-rel-sqlite\"]\n"
        )
    }

    fn req_for(
        profile: ProfileKind,
        relational: &str,
        bus: &str,
        blob: &str,
        keys: &str,
        orgs: usize,
    ) -> ProfileClosureRequest {
        ProfileClosureRequest {
            profile,
            relational_adapter: relational.into(),
            bus_adapter: bus.into(),
            events_adapter: "grdr-lake".into(),
            blob_adapter: blob.into(),
            keys_adapter: keys.into(),
            organisation_count: orgs,
        }
    }

    #[test]
    fn embedded_dist_manifest_resolves_all_three_profiles_and_rejects_mismatches() {
        let embedded_manifest = load_embedded_dist_manifest().expect("load embedded dist.toml");
        assert!(!embedded_manifest.phone_home);
        assert_eq!(
            embedded_manifest.signing.airgap_manifest_payload_type,
            "application/vnd.grdr.airgap-manifest+json"
        );
        assert!(
            embedded_manifest
                .signing
                .expected_dsse_payload_types(true)
                .contains(&"application/vnd.grdr.binary-manifest+json")
        );
        assert!(
            !embedded_manifest
                .signing
                .expected_dsse_payload_types(true)
                .contains(&"application/vnd.grdr.pack-manifest+json")
        );
        assert!(
            embedded_manifest
                .tier1_adapters
                .iter()
                .any(|a| a == "grdr-bus-nats")
        );

        let mut manifest = parse_dist_toml(&full_dist_toml()).expect("parse full dist manifest");
        manifest.tier1_adapters.push("local".into());

        let emb = resolve_profile_closure(
            &manifest,
            &req_for(
                ProfileKind::Embedded,
                "grdr-rel-sqlite",
                "grdr-bus-log",
                "grdr-store-local",
                "local",
                1,
            ),
        )
        .expect("embedded profile passes");
        assert_eq!(emb.bus_adapter, "grdr-bus-log");

        // Contrib-admitted `grdr-blob` and `kms` work cleanly across Ha and Distributed.
        let ha = resolve_profile_closure(
            &manifest,
            &req_for(
                ProfileKind::Ha,
                "grdr-rel-postgres",
                "grdr-bus-log",
                "grdr-blob",
                "kms",
                4,
            ),
        )
        .expect("ha profile with contrib adapters passes");
        assert_eq!(ha.relational_adapter, "grdr-rel-postgres");

        let dist = resolve_profile_closure(
            &manifest,
            &req_for(
                ProfileKind::Distributed,
                "grdr-rel-postgres",
                "grdr-bus-nats",
                "grdr-blob",
                "local",
                4,
            ),
        )
        .expect("distributed profile passes");
        assert_eq!(dist.bus_adapter, "grdr-bus-nats");

        // Unadmitted blob/keys adapters on raw embedded dist.toml fail closed via slot_requires_dist_admission.
        assert_eq!(
            resolve_profile_closure(
                &embedded_manifest,
                &req_for(
                    ProfileKind::Ha,
                    "grdr-rel-postgres",
                    "grdr-bus-log",
                    "grdr-blob",
                    "local",
                    1,
                ),
            )
            .expect_err("unadmitted blob/keys rejected")
            .code,
            CODE_CFG_PROFILE_CLOSURE
        );

        // Substring spoof in contrib (`evil-grdr-rel-sqlite`) is rejected by exact matching.
        assert_eq!(
            resolve_profile_closure(
                &manifest,
                &req_for(
                    ProfileKind::Embedded,
                    "evil-grdr-rel-sqlite",
                    "grdr-bus-log",
                    "grdr-store-local",
                    "local",
                    1,
                ),
            )
            .expect_err("substring spoof rejected")
            .code,
            CODE_CFG_PROFILE_CLOSURE
        );

        // organisation_count == 0, multi-org Embedded, wrong bus, Memory*, and Distributed missing bus fail.
        for bad_req in [
            req_for(
                ProfileKind::Embedded,
                "grdr-rel-sqlite",
                "grdr-bus-log",
                "grdr-store-local",
                "local",
                0,
            ),
            req_for(
                ProfileKind::Embedded,
                "grdr-rel-sqlite",
                "grdr-bus-log",
                "grdr-store-local",
                "local",
                2,
            ),
            req_for(
                ProfileKind::Ha,
                "grdr-rel-postgres",
                "grdr-bus-nats",
                "grdr-blob",
                "local",
                2,
            ),
            req_for(
                ProfileKind::Distributed,
                "grdr-rel-postgres",
                "grdr-bus-log",
                "grdr-blob",
                "local",
                2,
            ),
            req_for(
                ProfileKind::Ha,
                "MemoryRelationalStore",
                "grdr-bus-log",
                "grdr-blob",
                "local",
                1,
            ),
        ] {
            assert_eq!(
                resolve_profile_closure(&manifest, &bad_req)
                    .expect_err("invalid closure request must fail")
                    .code,
                CODE_CFG_PROFILE_CLOSURE
            );
        }

        // Strict parser rejects malformed lines, unknown section/keys, empty array items, and missing distributed bus.
        assert!(parse_dist_toml(&format!("{EMBEDDED_DIST_TOML}\nnot_a_kv_line\n")).is_err());
        assert!(parse_dist_toml(&format!("{EMBEDDED_DIST_TOML}\n[evil]\nx = \"1\"\n")).is_err());
        let empty_item = EMBEDDED_DIST_TOML.replace("\"grdr-store-local\",", "\"\",");
        assert!(parse_dist_toml(&empty_item).is_err());

        let escaped = EMBEDDED_DIST_TOML.replace(
            "channel_default = \"stable\"",
            "channel_default = \"sta\\\"ble\"",
        );
        assert_eq!(
            parse_dist_toml(&escaped).unwrap().channel_default,
            "sta\"ble"
        );

        assert!(
            resolve_profile_closure_with_support(
                &manifest,
                &req_for(
                    ProfileKind::Distributed,
                    "grdr-rel-postgres",
                    "grdr-bus-nats",
                    "grdr-blob",
                    "local",
                    2,
                ),
                "[platform.bus]\nembedded = \"sqlite-log\"\nha = \"postgresql-log\"\n",
            )
            .is_err()
        );
    }

    #[test]
    fn dist_trust_pins_parse_strictly_and_reject_malformed_inputs() {
        let embedded = load_embedded_dist_manifest().expect("embedded dist");
        assert!(!embedded.trust.require_platform_signature);
        assert!(embedded.trust.windows_authenticode_thumbprints.is_empty());
        assert!(embedded.trust.windows_authenticode_subjects.is_empty());
        assert!(embedded.trust.macos_team_id.is_empty());
        assert!(is_valid_macos_signing_id_prefix(
            &embedded.trust.macos_signing_id_prefix
        ));
        assert!(embedded.trust.linux_pgp_keyring_path.is_empty());
        assert!(!embedded.trust.has_any_platform_pin());

        let populated = EMBEDDED_DIST_TOML
            .replace(
                "require_platform_signature = false",
                "require_platform_signature = true",
            )
            .replace(
                "windows_authenticode_thumbprints = []",
                "windows_authenticode_thumbprints = [\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]",
            )
            .replace(
                "windows_authenticode_subjects = []",
                "windows_authenticode_subjects = [\"Example Publisher Ltd\"]",
            )
            .replace("macos_team_id = \"\"", "macos_team_id = \"ABCDE12345\"")
            .replace(
                "linux_pgp_keyring_path = \"\"",
                "linux_pgp_keyring_path = \"/etc/grdr/release-signing.asc\"",
            );
        let parsed = parse_dist_toml(&populated).expect("populated trust pins parse");
        assert!(parsed.trust.require_platform_signature);
        assert_eq!(parsed.trust.windows_authenticode_thumbprints.len(), 1);
        assert_eq!(
            parsed.trust.windows_authenticode_subjects,
            vec!["Example Publisher Ltd"]
        );
        assert_eq!(parsed.trust.macos_team_id, "ABCDE12345");
        assert_eq!(
            parsed.trust.linux_pgp_keyring_path,
            "/etc/grdr/release-signing.asc"
        );
        assert!(parsed.trust.has_any_platform_pin());

        let upper_thumbprint = EMBEDDED_DIST_TOML.replace(
            "windows_authenticode_thumbprints = []",
            "windows_authenticode_thumbprints = [\"0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef\"]",
        );
        assert!(parse_dist_toml(&upper_thumbprint).is_err());

        let short_thumbprint = EMBEDDED_DIST_TOML.replace(
            "windows_authenticode_thumbprints = []",
            "windows_authenticode_thumbprints = [\"deadbeef\"]",
        );
        assert!(parse_dist_toml(&short_thumbprint).is_err());

        let subject_without_thumbprint = EMBEDDED_DIST_TOML.replace(
            "windows_authenticode_subjects = []",
            "windows_authenticode_subjects = [\"Example Publisher\"]",
        );
        assert!(parse_dist_toml(&subject_without_thumbprint).is_err());

        let bad_team_id =
            EMBEDDED_DIST_TOML.replace("macos_team_id = \"\"", "macos_team_id = \"bad\"");
        assert!(parse_dist_toml(&bad_team_id).is_err());

        let bad_prefix = populated.replace(
            &format!(
                "macos_signing_id_prefix = \"{}\"",
                embedded.trust.macos_signing_id_prefix
            ),
            "macos_signing_id_prefix = \"bad prefix/with space\"",
        );
        assert!(parse_dist_toml(&bad_prefix).is_err());

        let traversal_keyring = EMBEDDED_DIST_TOML.replace(
            "linux_pgp_keyring_path = \"\"",
            "linux_pgp_keyring_path = \"../escape.asc\"",
        );
        assert!(parse_dist_toml(&traversal_keyring).is_err());

        let unknown_trust_key = EMBEDDED_DIST_TOML.replace(
            "require_platform_signature = false",
            "require_platform_signature = false\nunknown_trust_flag = true",
        );
        assert!(parse_dist_toml(&unknown_trust_key).is_err());
    }
}
