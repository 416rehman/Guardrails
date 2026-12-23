// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The catalogue `grdr scan` matches against: the one built into the release plus the signed
//! catalogue packs in `<data-dir>/catalogue-packs` that verify against the keys given with
//! `--pinned-key`, the same form the daemon takes. A pack that does not verify is reported and
//! never loaded.

use std::path::Path;

use grdr_agents::AgentCatalogue;
use grdr_agents::catalogue_packs::catalogue_with_installed_packs;
use grdr_model::catalogue_pack::CATALOGUE_PACKS_SUBDIR;
use grdr_model::{CodedError, TrustedKeyInfo};
use grdr_ports::LocalFsPort;

/// Reads one `--pinned-key <purpose>[,<purpose>]:<key_id>=<base64>` value.
pub(crate) fn parse_pinned_key(spec: &str) -> Result<TrustedKeyInfo, String> {
    TrustedKeyInfo::parse_pinned(spec).map_err(|err| err.to_string())
}

/// The catalogue to scan with and a warning for each pack file that was not loaded.
pub(crate) fn local_catalogue(
    data_dir: &Path,
    fs: &dyn LocalFsPort,
    pinned: &[TrustedKeyInfo],
) -> Result<(AgentCatalogue, Vec<String>), CodedError> {
    let base = AgentCatalogue::embedded()?;
    if pinned.is_empty() {
        return Ok((base, Vec::new()));
    }
    let (catalogue, report) =
        catalogue_with_installed_packs(base, &data_dir.join(CATALOGUE_PACKS_SUBDIR), fs, pinned);
    let warnings = report
        .refused
        .iter()
        .map(|reason| format!("Catalogue pack not loaded: {reason}"))
        .collect();
    Ok((catalogue, warnings))
}

#[cfg(test)]
mod tests {
    use grdr_crypto::SigningKeypair;
    use grdr_model::KeyPurpose;
    use grdr_model::catalogue_pack::CataloguePackEnvelope;
    use grdr_model::discovery_probe::CataloguePackKind;

    use super::*;

    const ZEPHYR: &str =
        include_str!("../../../crates/grdr-agents/tests/fixtures/zephyr-agent.yaml");

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("grdr-scan-cat-{}", uuid::Uuid::now_v7()));
            std::fs::create_dir_all(path.join(CATALOGUE_PACKS_SUBDIR)).expect("mkdir");
            Self(path)
        }

        fn install(&self, name: &str, raw: &str) {
            std::fs::write(self.0.join(CATALOGUE_PACKS_SUBDIR).join(name), raw).expect("write");
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn envelope(signer: &SigningKeypair, kind: CataloguePackKind, yaml: &str) -> String {
        serde_json::to_string(&CataloguePackEnvelope::seal(kind, yaml, signer)).expect("encode")
    }

    fn pinned(signer: &SigningKeypair) -> Vec<TrustedKeyInfo> {
        vec![TrustedKeyInfo::new(
            signer.key_id(),
            signer.public_key_b64(),
            &[KeyPurpose::CataloguePack],
        )]
    }

    fn knows_zephyr(catalogue: &AgentCatalogue) -> bool {
        catalogue.resolve("zephyr-agent").is_some()
    }

    #[test]
    fn an_installed_pack_adds_an_agent_to_the_scan_catalogue() {
        let signer = SigningKeypair::generate().expect("key");
        let dir = TempDir::new();
        dir.install(
            "zephyr.json",
            &envelope(&signer, CataloguePackKind::Catalogue, ZEPHYR),
        );
        let (catalogue, warnings) =
            local_catalogue(&dir.0, &grdr_peer_os::OsLocalFs, &pinned(&signer)).expect("loads");
        assert!(knows_zephyr(&catalogue));
        assert!(warnings.is_empty());
    }

    #[test]
    fn a_pack_signed_by_an_unpinned_key_is_reported_and_not_loaded() {
        let dir = TempDir::new();
        let forger = SigningKeypair::generate().expect("key");
        dir.install(
            "zephyr.json",
            &envelope(&forger, CataloguePackKind::Catalogue, ZEPHYR),
        );
        let pinned_key = SigningKeypair::generate().expect("key");
        let (catalogue, warnings) =
            local_catalogue(&dir.0, &grdr_peer_os::OsLocalFs, &pinned(&pinned_key)).expect("loads");
        assert!(!knows_zephyr(&catalogue));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
    }

    #[test]
    fn without_a_pinned_key_no_pack_is_read() {
        let signer = SigningKeypair::generate().expect("key");
        let dir = TempDir::new();
        dir.install(
            "zephyr.json",
            &envelope(&signer, CataloguePackKind::Catalogue, ZEPHYR),
        );
        let (catalogue, warnings) =
            local_catalogue(&dir.0, &grdr_peer_os::OsLocalFs, &[]).expect("loads");
        assert!(!knows_zephyr(&catalogue));
        assert!(warnings.is_empty());
    }

    #[test]
    fn a_malformed_pinned_key_is_refused() {
        assert!(parse_pinned_key("catalogue-pack:id=").is_err());
        assert!(
            parse_pinned_key("nonsense:id=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_err()
        );
    }
}
