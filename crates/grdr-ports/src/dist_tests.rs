// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;
use crate::tenant::ProfileKind;

const PARTNER_DIST_TOML: &str = include_str!("../../../tests/fixtures/partner-dist.toml");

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
fn shipped_dist_manifest_parses_all_sections_and_closes_all_three_profiles() {
    let manifest = load_embedded_dist_manifest().expect("load embedded dist.toml");
    assert!(!manifest.phone_home);
    assert_eq!(manifest.channel_default, "stable");
    assert_eq!(
        manifest.endpoints.docs_origin,
        "https://416rehman.github.io/Guardrails"
    );
    assert!(manifest.endpoints.status_origin.is_empty());
    assert!(manifest.endpoints.enrol_origin.is_empty());
    assert!(manifest.endpoints.telemetry_origin.is_empty());
    assert_eq!(manifest.registries.winget, "Loonaro.GuardrailsADR");
    assert_eq!(manifest.trust.mode, DistTrustMode::Tuf);
    assert_eq!(
        manifest.trust.initial_root_path,
        "deploy/release/tuf/1.root.json"
    );
    assert_eq!(manifest.updates.sources.len(), 3);
    assert_eq!(
        manifest.targets_origin(),
        Some("https://github.com/416rehman/Guardrails/releases/download")
    );
    assert_eq!(
        manifest.signing.airgap_manifest_payload_type,
        "application/vnd.grdr.airgap-manifest+json"
    );
    assert!(
        manifest
            .signing
            .expected_dsse_payload_types(true)
            .contains(&"application/vnd.grdr.binary-manifest+json")
    );
    assert!(
        !manifest
            .signing
            .expected_dsse_payload_types(true)
            .contains(&"application/vnd.grdr.pack-manifest+json")
    );
    assert_eq!(manifest.links.limits, "contracts/limits.toml");
    assert!(manifest.links.airgap_supported);

    // Conformance against the unmodified shipped dist.toml (zero test-injected contrib adapters).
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
    .expect("embedded profile passes on shipped dist.toml");
    assert_eq!(emb.bus_adapter, "grdr-bus-log");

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
    .expect("ha profile passes on shipped dist.toml");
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
    .expect("distributed profile passes on shipped dist.toml");
    assert_eq!(dist.bus_adapter, "grdr-bus-nats");
}

#[test]
fn profile_closure_rejects_spoofs_invalid_counts_and_missing_bus_mappings() {
    let raw = format!("{EMBEDDED_DIST_TOML}\ncontrib = [\"evil-grdr-rel-sqlite\"]\n");
    let manifest = parse_dist_toml(&raw).expect("parse dist manifest with contrib");

    for bad_req in [
        req_for(
            ProfileKind::Embedded,
            "evil-grdr-rel-sqlite",
            "grdr-bus-log",
            "grdr-store-local",
            "local",
            1,
        ),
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
fn partner_fixture_parses_with_priority_order_and_zero_upstream_origins() {
    let manifest = parse_dist_toml(PARTNER_DIST_TOML).expect("parse partner fixture");
    assert_eq!(manifest.channel_default, "beta");
    let ordered: Vec<&str> = manifest
        .update_sources_by_priority()
        .into_iter()
        .map(|s| s.id.as_str())
        .collect();
    assert_eq!(
        ordered,
        vec!["partner-tuf", "partner-releases", "partner-mirror"]
    );
    assert_eq!(
        manifest.targets_origin(),
        Some("https://downloads.partner.example/releases/download")
    );

    let all_uris = [
        manifest.endpoints.docs_origin.as_str(),
        manifest.endpoints.status_origin.as_str(),
        manifest.endpoints.enrol_origin.as_str(),
        manifest.endpoints.telemetry_origin.as_str(),
        manifest.registries.container.as_str(),
        manifest.registries.helm_oci.as_str(),
        manifest.registries.apt.as_str(),
        manifest.registries.rpm.as_str(),
        manifest.signing.oidc_issuer.as_str(),
    ];
    for uri in all_uris {
        for forbidden in ["416rehman", "guardrailshq", "jsdelivr.net", "github.com"] {
            assert!(
                !uri.contains(forbidden),
                "partner origin leaked {forbidden}: {uri}"
            );
        }
    }
    for src in &manifest.updates.sources {
        for forbidden in ["416rehman", "guardrailshq", "jsdelivr.net", "github.com"] {
            assert!(
                !src.uri.contains(forbidden),
                "partner source leaked {forbidden}: {}",
                src.uri
            );
        }
    }
}

#[test]
fn strict_parser_rejects_unknown_keys_duplicate_origins_and_invalid_values() {
    let escaped = EMBEDDED_DIST_TOML.replace(
        "channel_default = \"stable\"",
        "channel_default = \"sta\\\"ble\"",
    );
    assert_eq!(
        parse_dist_toml(&escaped).unwrap().channel_default,
        "sta\"ble"
    );

    let cases = [
        format!("{EMBEDDED_DIST_TOML}\nnot_a_kv_line\n"),
        format!("{EMBEDDED_DIST_TOML}\n[evil]\nx = \"1\"\n"),
        EMBEDDED_DIST_TOML.replace("\"grdr-store-local\",", "\"\","),
        EMBEDDED_DIST_TOML.replace("phone_home = false", "phone_home = true"),
        EMBEDDED_DIST_TOML.replace("grdr.dist.v1alpha1", "grdr.dist.v99"),
        EMBEDDED_DIST_TOML.replace(
            "docs_origin = \"https://416rehman.github.io/Guardrails\"",
            "docs_origin = \"https://416rehman.github.io/Guardrails/tuf/\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "docs_origin = \"https://416rehman.github.io/Guardrails\"",
            "docs_origin = \"https:///missing-host\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "id = \"project-github-releases\"",
            "id = \"project-github-pages\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "default_authority = \"self\"",
            "default_authority = \"unknown\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "docs_origin = \"https://416rehman.github.io/Guardrails\"",
            "release_origin = \"https://dup.example\"\ndocs_origin = \"https://416rehman.github.io/Guardrails\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "docs_origin = \"https://416rehman.github.io/Guardrails\"",
            "docs_origin = \"http://416rehman.github.io/Guardrails\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "docs_origin = \"https://416rehman.github.io/Guardrails\"",
            "docs_origin = \"https://user:pass@docs.example\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "docs_origin = \"https://416rehman.github.io/Guardrails\"",
            "docs_origin = \"https://docs.example:0\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "docs_origin = \"https://416rehman.github.io/Guardrails\"",
            "docs_origin = \"https://416REHMAN.github.io.:443/Guardrails/tuf\"",
        ),
        EMBEDDED_DIST_TOML.replace("role = \"targets\"", "role = \"mirror\""),
        EMBEDDED_DIST_TOML.replace(
            "sigstore_oidc_issuer = \"https://token.actions.githubusercontent.com\"",
            "sigstore_oidc_issuer = \"http://token.actions.githubusercontent.com\"",
        ),
        "a".repeat(MAX_DIST_TOML_BYTES.saturating_add(1)),
    ];
    for bad in cases {
        let err = parse_dist_toml(&bad).expect_err("invalid dist.toml must be rejected");
        assert_eq!(err.code, CODE_CFG_PROFILE_CLOSURE, "{err}");
    }
}

#[test]
fn dist_trust_pins_parse_strictly_and_reject_malformed_inputs() {
    let embedded = load_embedded_dist_manifest().expect("embedded dist");
    assert!(!embedded.trust.require_platform_signature);
    assert!(!embedded.trust.has_any_platform_pin());
    assert!(is_valid_macos_signing_id_prefix(
        &embedded.trust.macos_signing_id_prefix
    ));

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
    assert!(parsed.trust.has_any_platform_pin());
    assert_eq!(parsed.trust.macos_team_id, "ABCDE12345");

    let bad_cases = [
        EMBEDDED_DIST_TOML.replace(
            "windows_authenticode_thumbprints = []",
            "windows_authenticode_thumbprints = [\"0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef\"]",
        ),
        EMBEDDED_DIST_TOML.replace(
            "windows_authenticode_thumbprints = []",
            "windows_authenticode_thumbprints = [\"deadbeef\"]",
        ),
        EMBEDDED_DIST_TOML.replace(
            "windows_authenticode_subjects = []",
            "windows_authenticode_subjects = [\"Example Publisher\"]",
        ),
        EMBEDDED_DIST_TOML.replace("macos_team_id = \"\"", "macos_team_id = \"bad\""),
        populated.replace(
            &format!(
                "macos_signing_id_prefix = \"{}\"",
                embedded.trust.macos_signing_id_prefix
            ),
            "macos_signing_id_prefix = \"bad prefix/with space\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "linux_pgp_keyring_path = \"\"",
            "linux_pgp_keyring_path = \"../escape.asc\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "linux_pgp_keyring_path = \"\"",
            "linux_pgp_keyring_path = \"/etc/./escape.asc\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "linux_pgp_keyring_path = \"\"",
            "linux_pgp_keyring_path = \"etc\\\\escape.asc\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "initial_root_path = \"deploy/release/tuf/1.root.json\"",
            "initial_root_path = \"/abs/1.root.json\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "initial_root_path = \"deploy/release/tuf/1.root.json\"",
            "initial_root_path = \"./deploy/release/tuf/1.root.json\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "initial_root_path = \"deploy/release/tuf/1.root.json\"",
            "initial_root_path = \"deploy\\\\release\\\\1.root.json\"",
        ),
        EMBEDDED_DIST_TOML.replace(
            "require_platform_signature = false",
            "require_platform_signature = false\nunknown_trust_flag = true",
        ),
    ];
    for bad in bad_cases {
        assert!(
            parse_dist_toml(&bad).is_err(),
            "expected trust error for:\n{bad}"
        );
    }
}
