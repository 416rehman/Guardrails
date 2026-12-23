// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Conformance validation for the shared secret lists in `packs/lists` (`D-10`, `P8`).

use std::path::Path;

use grdr_model::SecretMarkerPack;
use grdr_model::content_recognisers::ContentRecogniserCatalog;
use grdr_schema_lint::VocabularyRegistry;

use crate::ConformanceError;
use crate::pack_manifest::{check_no_em_dash_or_vocab, conf_err, read_regular_text};

/// Builds the export marker pack from `secret-markers.yaml` and `content-recognisers.yaml` the
/// way the product does, so a list that the product would refuse fails here first.
pub fn validate_secret_marker_lists(
    lists_dir: &Path,
    vocab: &VocabularyRegistry,
) -> Result<(), ConformanceError> {
    let markers_path = lists_dir.join("secret-markers.yaml");
    let recognisers_path = lists_dir.join("content-recognisers.yaml");
    let markers = read_regular_text(&markers_path)?;
    let recognisers = read_regular_text(&recognisers_path)?;
    check_no_em_dash_or_vocab(&markers_path, &markers, vocab)?;
    let catalogue = ContentRecogniserCatalog::from_yaml(&recognisers)
        .map_err(|e| conf_err("content-recognisers", &e))?;
    SecretMarkerPack::from_marker_list(&markers, catalogue)
        .map_err(|e| conf_err("secret-markers", &e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use grdr_schema_lint::parse_vocabulary_toml;

    use super::*;

    const MARKERS: &str = include_str!("../../../packs/lists/secret-markers.yaml");
    const RECOGNISERS: &str = include_str!("../../../packs/lists/content-recognisers.yaml");
    const VOCAB: &str = include_str!("../../../contracts/interface/vocabulary.toml");

    fn lists_dir(tag: &str, markers: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "grdr-conf-secret-markers-{}-{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        fs::write(dir.join("secret-markers.yaml"), markers).expect("markers");
        fs::write(dir.join("content-recognisers.yaml"), RECOGNISERS).expect("recognisers");
        dir
    }

    #[test]
    fn shipped_lists_pass_and_a_mistyped_key_fails() {
        let vocab = parse_vocabulary_toml(VOCAB).expect("vocab");
        let ok = lists_dir("ok", MARKERS);
        assert!(validate_secret_marker_lists(&ok, &vocab).is_ok());
        let typo = lists_dir(
            "typo",
            &MARKERS.replace("secret_key_names:", "secret_key_name:"),
        );
        assert!(validate_secret_marker_lists(&typo, &vocab).is_err());
        let _ = fs::remove_dir_all(ok);
        let _ = fs::remove_dir_all(typo);
    }
}
