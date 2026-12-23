// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::SigningKeypair;
use grdr_model::KeyPurpose;
use grdr_model::discovery_probe::CataloguePackKind;

use super::*;
use crate::test_fs::TestLocalFs;

const ZEPHYR: &str = include_str!("../tests/fixtures/zephyr-agent.yaml");
const MAX_BYTES: u64 = 1_048_576;

fn key() -> SigningKeypair {
    SigningKeypair::generate().expect("key")
}

fn trusted(key: &SigningKeypair) -> Vec<TrustedKeyInfo> {
    vec![TrustedKeyInfo::new(
        key.key_id(),
        key.public_key_b64(),
        &[KeyPurpose::CataloguePack],
    )]
}

fn sealed(kind: CataloguePackKind, yaml: &str, key: &SigningKeypair) -> String {
    serde_json::to_string(&CataloguePackEnvelope::seal(kind, yaml, key)).expect("encode")
}

fn source(name: &str, kind: CataloguePackKind, yaml: &str) -> CataloguePackSource {
    CataloguePackSource {
        name: name.to_owned(),
        kind,
        yaml: yaml.to_owned(),
    }
}

fn stack() -> CatalogueStack {
    CatalogueStack::new(AgentCatalogue::embedded().expect("embedded"))
}

fn knows_zephyr(stack: &CatalogueStack) -> bool {
    stack.effective().resolve("zephyr-agent").is_some()
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("grdr-catpack-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("mkdir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_new_agent_is_found_without_a_rebuild() {
    let mut stack = stack();
    assert!(!knows_zephyr(&stack));
    let report = stack.sync(
        &CataloguePacksSync {
            packs: vec![source("zephyr.json", CataloguePackKind::Catalogue, ZEPHYR)],
            unverified: Vec::new(),
        },
        MAX_BYTES,
    );
    assert_eq!(report.loaded, 1);
    assert!(report.refused.is_empty() && report.held.is_empty());
    assert!(knows_zephyr(&stack));
    assert!(
        report
            .route_plan
            .llm_hosts
            .iter()
            .any(|h| h == "api.zephyr.test")
    );
}

#[test]
fn a_file_that_stops_verifying_keeps_its_last_good_entry() {
    let mut stack = stack();
    let good = CataloguePacksSync {
        packs: vec![source(
            "zephyr.json",
            CataloguePackKind::OrgCatalogue,
            ZEPHYR,
        )],
        unverified: Vec::new(),
    };
    stack.sync(&good, MAX_BYTES);
    assert!(knows_zephyr(&stack));

    let tampered = CataloguePacksSync {
        packs: Vec::new(),
        unverified: vec!["zephyr.json".to_owned()],
    };
    let report = stack.sync(&tampered, MAX_BYTES);
    assert!(knows_zephyr(&stack), "the earlier catalogue stays active");
    assert_eq!(report.held, ["zephyr.json"]);
    assert_eq!(report.loaded, 1);

    let removed = stack.sync(&CataloguePacksSync::default(), MAX_BYTES);
    assert!(!knows_zephyr(&stack), "a deleted file removes its entry");
    assert_eq!(removed.loaded, 0);
}

#[test]
fn a_tampered_file_with_nothing_before_it_is_refused() {
    let mut stack = stack();
    let report = stack.sync(
        &CataloguePacksSync {
            packs: Vec::new(),
            unverified: vec!["zephyr.json".to_owned()],
        },
        MAX_BYTES,
    );
    assert!(!knows_zephyr(&stack));
    assert_eq!(report.refused.len(), 1);
    assert!(report.held.is_empty());
}

#[test]
fn an_entry_that_stops_layering_keeps_its_last_good_entry() {
    let mut stack = stack();
    let first = CataloguePacksSync {
        packs: vec![source(
            "zephyr.json",
            CataloguePackKind::OrgCatalogue,
            ZEPHYR,
        )],
        unverified: Vec::new(),
    };
    stack.sync(&first, MAX_BYTES);
    let broken = CataloguePacksSync {
        packs: vec![source(
            "zephyr.json",
            CataloguePackKind::OrgCatalogue,
            "id: [",
        )],
        unverified: Vec::new(),
    };
    let report = stack.sync(&broken, MAX_BYTES);
    assert!(knows_zephyr(&stack));
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.held, ["zephyr.json"]);
}

#[test]
fn provider_entries_layer_below_organisation_entries() {
    let mut stack = stack();
    let provider = ZEPHYR.replace("zephyr", "msp");
    let org = provider
        .replace("id: msp-agent", "id: acme-agent")
        .replace("aliases: [msp]", "aliases: [acme]")
        .replace("name: Zephyr Agent", "name: Acme Agent");
    let report = stack.sync(
        &CataloguePacksSync {
            packs: vec![
                source("a-org.json", CataloguePackKind::OrgCatalogue, &org),
                source(
                    "z-provider.json",
                    CataloguePackKind::ProviderCatalogue,
                    &provider,
                ),
            ],
            unverified: Vec::new(),
        },
        MAX_BYTES,
    );
    assert_eq!(report.loaded, 1, "{:?}", report.refused);
    assert!(stack.effective().resolve("msp-agent").is_some());
    assert!(stack.effective().resolve("acme-agent").is_none());
    assert_eq!(report.refused.len(), 1);
}

#[test]
fn an_entry_over_the_size_cap_is_refused() {
    let mut stack = stack();
    let report = stack.sync(
        &CataloguePacksSync {
            packs: vec![source("zephyr.json", CataloguePackKind::Catalogue, ZEPHYR)],
            unverified: Vec::new(),
        },
        16,
    );
    assert!(!knows_zephyr(&stack));
    assert_eq!(report.refused.len(), 1);
}

#[test]
fn the_directory_reader_separates_verified_from_unverified_files() {
    let signer = key();
    let dir = TempDir::new();
    std::fs::write(
        dir.0.join("zephyr.json"),
        sealed(CataloguePackKind::OrgCatalogue, ZEPHYR, &signer),
    )
    .expect("write");
    std::fs::write(
        dir.0.join("forged.json"),
        sealed(CataloguePackKind::Catalogue, ZEPHYR, &key()),
    )
    .expect("write");
    std::fs::write(dir.0.join("notes.txt"), "not a pack").expect("write");

    let sync = read_catalogue_packs(&dir.0, &TestLocalFs, &trusted(&signer));
    let names: Vec<&str> = sync.packs.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["zephyr.json"]);
    assert_eq!(sync.unverified, ["forged.json"]);

    let missing = read_catalogue_packs(&dir.0.join("none"), &TestLocalFs, &trusted(&signer));
    assert!(missing.packs.is_empty() && missing.unverified.is_empty());
}
