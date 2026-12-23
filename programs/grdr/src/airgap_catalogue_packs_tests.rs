// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Signed catalogue packs inside an air-gap bundle: carried, verified and extracted.

use std::fs;
use std::path::{Path, PathBuf};

use grdr_agents::AgentCatalogue;
use grdr_agents::catalogue_packs::catalogue_with_installed_packs;
use grdr_crypto::SigningKeypair;
use grdr_model::catalogue_pack::{CATALOGUE_PACKS_SUBDIR, CataloguePackEnvelope};
use grdr_model::discovery_probe::CataloguePackKind;
use grdr_model::{KeyPurpose, SigningKeypairExt as _, TrustedKeyInfo};

use super::AirgapCliError;
use super::airgap_catalogue_packs::{
    CataloguePacksInput, load_verified_catalogue_packs, parse_catalogue_trust_keys,
};
use super::airgap_s31_authority::{S31Authority, build_with_authority, create_authority};
use super::airgap_s31_extended::{empty_s31_req, write_s31_packs};
use super::airgap_verify_flow::{AirgapVerifyRequest, verify_airgap_tar};
use crate::airgap_bundle::AirgapBuildSummary;
use crate::tar_archive::{read_tar_file, write_tar_file};

const ZEPHYR: &str = include_str!("../../../crates/grdr-agents/tests/fixtures/zephyr-agent.yaml");

struct Site {
    root: PathBuf,
    authority: S31Authority,
    packs: PathBuf,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn site() -> Site {
    let root = std::env::temp_dir().join(format!(
        "grdr-airgap-catalogue-{}",
        uuid::Uuid::now_v7().simple()
    ));
    fs::create_dir(&root).expect("site dir");
    let packs = root.join("packs");
    write_s31_packs(&packs).expect("packs");
    let authority = create_authority(&root.join("authority"), "catalogue").expect("authority");
    Site {
        root,
        authority,
        packs,
    }
}

fn signer() -> SigningKeypair {
    SigningKeypair::from_seed([34; 32])
}

fn trusted(key: &SigningKeypair) -> Vec<TrustedKeyInfo> {
    let spec = key
        .public_info_for(&[KeyPurpose::CataloguePack])
        .pinned_spec();
    parse_catalogue_trust_keys(&[spec]).expect("pin")
}

fn write_pack(dir: &Path, name: &str, signer: &SigningKeypair) {
    fs::create_dir_all(dir).expect("dir");
    let envelope = CataloguePackEnvelope::seal(CataloguePackKind::Catalogue, ZEPHYR, signer);
    fs::write(
        dir.join(name),
        serde_json::to_string(&envelope).expect("encode"),
    )
    .expect("write");
}

fn build(
    site: &Site,
    input: CataloguePacksInput<'_>,
) -> Result<AirgapBuildSummary, AirgapCliError> {
    let tar = site.root.join("bundle.tar");
    let mut req = empty_s31_req(&site.packs, &tar, "catalogue", "1.0.0");
    req.catalogue_packs = Some(input);
    build_with_authority(&req, &site.authority)
}

fn verify_request<'a>(
    site: &'a Site,
    summary: &'a AirgapBuildSummary,
    tar: &'a Path,
) -> AirgapVerifyRequest<'a> {
    AirgapVerifyRequest {
        override_root: Some(&site.authority.root_path),
        expected_fingerprint: Some(&summary.root_fingerprint),
        accept_terms_digest: Some(&summary.manifest_sha256),
        ..AirgapVerifyRequest::new(tar, "op-1")
    }
}

#[test]
fn a_bundle_carries_the_catalogue_pack_and_an_endpoint_loads_it_after_import() {
    let site = site();
    let key = signer();
    let keys = trusted(&key);
    let source = site.root.join("catalogue-source");
    write_pack(&source, "zephyr.json", &key);

    let summary = build(
        &site,
        CataloguePacksInput {
            dir: &source,
            trusted: &keys,
        },
    )
    .expect("build");
    let tar = site.root.join("bundle.tar");
    let extract = site.root.join("extracted");
    verify_airgap_tar(&AirgapVerifyRequest {
        extract_dir: Some(&extract),
        ..verify_request(&site, &summary, &tar)
    })
    .expect("verify");

    let carried = extract.join(CATALOGUE_PACKS_SUBDIR);
    assert_eq!(
        fs::read(carried.join("zephyr.json")).expect("carried"),
        fs::read(source.join("zephyr.json")).expect("source")
    );

    let embedded = AgentCatalogue::embedded().expect("embedded");
    assert!(embedded.resolve("zephyr-agent").is_none());
    let (loaded, report) =
        catalogue_with_installed_packs(embedded, &carried, &grdr_peer_os::OsLocalFs, &keys);
    assert!(report.refused.is_empty(), "{:?}", report.refused);
    assert!(loaded.resolve("zephyr-agent").is_some());
}

#[test]
fn a_pack_signed_by_an_unpinned_key_stops_the_build() {
    let site = site();
    let source = site.root.join("catalogue-source");
    write_pack(&source, "zephyr.json", &SigningKeypair::from_seed([35; 32]));
    let keys = trusted(&signer());
    let refused = build(
        &site,
        CataloguePacksInput {
            dir: &source,
            trusted: &keys,
        },
    )
    .expect_err("refused");
    assert!(
        refused.to_string().contains("GRDR-AIRGAP-0018"),
        "{refused}"
    );
}

#[test]
fn only_signed_pack_files_are_accepted() {
    let site = site();
    let key = signer();
    let keys = trusted(&key);
    let source = site.root.join("catalogue-source");
    write_pack(&source, "zephyr.json", &key);
    fs::write(source.join("notes.txt"), "not a pack").expect("write");
    let input = CataloguePacksInput {
        dir: &source,
        trusted: &keys,
    };
    assert!(load_verified_catalogue_packs(&input).is_err());

    let empty = site.root.join("empty");
    fs::create_dir(&empty).expect("dir");
    let input = CataloguePacksInput {
        dir: &empty,
        trusted: &keys,
    };
    assert!(load_verified_catalogue_packs(&input).is_err());
}

#[test]
fn a_trust_key_must_be_pinned_for_catalogue_packs() {
    let wrong = signer()
        .public_info_for(&[KeyPurpose::PolicyBundle])
        .pinned_spec();
    assert!(parse_catalogue_trust_keys(&[wrong]).is_err());
}

#[test]
fn a_pack_edited_inside_the_bundle_fails_verification() {
    let site = site();
    let key = signer();
    let keys = trusted(&key);
    let source = site.root.join("catalogue-source");
    write_pack(&source, "zephyr.json", &key);
    let summary = build(
        &site,
        CataloguePacksInput {
            dir: &source,
            trusted: &keys,
        },
    )
    .expect("build");

    let tar = site.root.join("bundle.tar");
    let mut entries = read_tar_file(&tar).expect("read");
    let carried = entries
        .iter_mut()
        .find(|entry| entry.path == "catalogue-packs/zephyr.json")
        .expect("carried pack");
    let edited = String::from_utf8(carried.bytes.clone())
        .expect("text")
        .replace("Zephyr Agent", "Zephyr Agenx");
    carried.bytes = edited.into_bytes();
    write_tar_file(&tar, &entries).expect("write");

    assert!(verify_airgap_tar(&verify_request(&site, &summary, &tar)).is_err());
}
