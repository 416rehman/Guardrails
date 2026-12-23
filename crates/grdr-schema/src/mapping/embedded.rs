// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The mapping manifests shipped with Guardrails, compiled in and parsed once.

use std::sync::OnceLock;

use super::error::MappingError;
use super::manifest::MappingManifest;

const SHIPPED: [&str; 8] = [
    include_str!("../../mappings/ocsf/1.9.0.yaml"),
    include_str!("../../mappings/ocsf/1.3.0.yaml"),
    include_str!("../../mappings/ecs/9.5.0.yaml"),
    include_str!("../../mappings/asim/0.1.0.yaml"),
    include_str!("../../mappings/udm/1.0.0.yaml"),
    include_str!("../../mappings/otel-genai/1.11.1.yaml"),
    include_str!("../../mappings/splunk-cim/1.0.0.yaml"),
    include_str!("../../mappings/native/1.yaml"),
];

static EMBEDDED: OnceLock<Result<Vec<MappingManifest>, MappingError>> = OnceLock::new();

/// Every shipped manifest, or the error of the first that does not load.
pub fn embedded_manifests() -> Result<&'static [MappingManifest], MappingError> {
    EMBEDDED
        .get_or_init(|| parse_all(&SHIPPED))
        .as_deref()
        .map_err(Clone::clone)
}

fn parse_all(sources: &[&str]) -> Result<Vec<MappingManifest>, MappingError> {
    sources
        .iter()
        .map(|source| MappingManifest::from_yaml(source))
        .collect()
}

/// The first manifest of `dialect` (any letter case) whose version starts with `version_prefix`.
pub fn find_manifest<'a>(
    manifests: &'a [MappingManifest],
    dialect: &str,
    version_prefix: Option<&str>,
) -> Option<&'a MappingManifest> {
    manifests.iter().find(|manifest| {
        manifest.dialect.eq_ignore_ascii_case(dialect)
            && version_prefix.is_none_or(|prefix| manifest.version.starts_with(prefix))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_bad_shipped_file_fails_the_whole_set() {
        let error = parse_all(&[SHIPPED[0], "schema: grdr.export-mapping.v1\n"])
            .expect_err("a manifest of another schema revision must not load");
        assert!(matches!(
            error,
            MappingError::Parse(_) | MappingError::Invalid(_)
        ));
    }

    #[test]
    fn every_shipped_file_loads() {
        assert_eq!(
            embedded_manifests().expect("shipped manifests").len(),
            SHIPPED.len()
        );
    }
}
